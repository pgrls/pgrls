"""Where in the SQL text the object a finding names is defined.

An offline source is text, so a finding's logical location
(`schema.table[.policy]`) can be traced to the statement that defines the
object. The Language Server underlines it; `pgrls lint --sql-file` puts its
file and lines in the `github` and `sarif` reports.

Protocol-free on purpose: the Language Server's package (`lsprotocol`) is an
optional extra, and the CLI must not need it.
"""
from __future__ import annotations

import bisect
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NamedTuple

import pglast
from pglast.enums import ObjectType

from pgrls.schema_sources import (
    SchemaSourceError,
    _check_psql_meta_commands,
    _data_derived_relation,
    _drop_name_parts,
    _drop_table_key,
    _model_statements,
    _relation_key,
    _split_psql_meta_commands,
)
from pgrls.violations import SourceLocation, Violation

Span = tuple[int, int]
_Key = tuple[str, str]  # (schema, table)

_DEFAULT_SCHEMA = "public"


@dataclass
class _TableSpans:
    created: Span | None = None
    # The first ALTER of the table: its place when the SQL has no CREATE.
    altered: Span | None = None
    policies: dict[str, Span] = field(default_factory=dict)
    # By column: the column-level GRANT (`GRANT SELECT (col) ON t TO role`),
    # the statement SEC045 flags.
    grants: dict[str, Span] = field(default_factory=dict)


class ObjectSpans:
    """The statement defining each object the SQL leaves in place.

    Statements are replayed in order, as `schema_from_sql` does, so a policy
    or table dropped and made again is found at its last `CREATE`, and a
    renamed one under its new name.
    """

    def __init__(self) -> None:
        self._tables: dict[_Key, _TableSpans] = {}

    def index(self) -> Callable[[Violation], Span | None]:
        """A lookup from a finding to its span (None if the SQL does not
        define its object)."""
        tables: dict[str, Span] = {}
        policies: dict[str, Span] = {}
        grants: dict[str, Span] = {}
        for key, table in self._tables.items():
            name = ".".join(key)
            if (span := table.created or table.altered) is not None:
                tables[name] = span
            policies.update({f"{name}.{p}": at for p, at in table.policies.items()})
            grants.update({f"{name}.{c}": at for c, at in table.grants.items()})

        def find(violation: Violation) -> Span | None:
            location = violation.location
            if not location:
                return None
            # `schema.table.X` names a policy, or, in SEC045's findings, a
            # granted column: a table may have both under one name.
            members = ((grants, policies) if violation.rule_id == "SEC045"
                       else (policies, grants))
            for spans in (tables, *members):
                if location in spans:
                    return spans[location]
            # Anything else on a table: the table itself.
            return tables.get(location.rpartition(".")[0])

        return find

    def _at(self, relation: Any) -> _TableSpans | None:
        key = _relation_key(relation, _DEFAULT_SCHEMA)
        return None if key is None else self._tables.setdefault(key, _TableSpans())

    def replay(self, stmt: Any, span: Span) -> None:
        """Apply one statement of the SQL, which stands at `span`."""
        kind = type(stmt).__name__
        created = stmt.relation if kind == "CreateStmt" else _data_derived_relation(stmt)
        if created is not None:
            table = self._at(created)
            if table is not None and not (
                    getattr(stmt, "if_not_exists", False) and table.created):
                table.created = span
        elif kind == "AlterTableStmt":
            table = self._at(stmt.relation)
            if table is not None and table.altered is None:
                table.altered = span
        elif kind == "CreatePolicyStmt":
            table = self._at(stmt.table)
            if table is not None:
                table.policies[stmt.policy_name] = span
        elif kind == "AlterPolicyStmt":
            table = self._at(stmt.table)
            # Its predicate is now written here, not in the CREATE.
            if (table is not None and stmt.policy_name in table.policies
                    and (stmt.qual is not None or stmt.with_check is not None)):
                table.policies[stmt.policy_name] = span
        elif kind == "GrantStmt" and stmt.is_grant:
            columns = {col.sval for priv in stmt.privileges or ()
                       for col in priv.cols or ()}
            for obj in stmt.objects or () if columns else ():
                if type(obj).__name__ == "RangeVar" and (table := self._at(obj)):
                    for column in columns:
                        table.grants.setdefault(column, span)
        elif kind == "DropStmt":
            self._drop(stmt)
        elif kind == "RenameStmt":
            self._rename(stmt)

    def _drop(self, stmt: Any) -> None:
        if stmt.removeType == ObjectType.OBJECT_SCHEMA:
            gone = {getattr(item, "sval", None) for item in stmt.objects or ()}
            self._tables = {k: t for k, t in self._tables.items() if k[0] not in gone}
        elif stmt.removeType == ObjectType.OBJECT_TABLE:
            for name in stmt.objects or ():
                if parts := _drop_name_parts(name):
                    self._tables.pop(_drop_table_key(parts, _DEFAULT_SCHEMA), None)
        elif stmt.removeType == ObjectType.OBJECT_POLICY:
            for name in stmt.objects or ():
                *on, policy = _drop_name_parts(name) or [""]
                if on and (table := self._tables.get(_drop_table_key(on, _DEFAULT_SCHEMA))):
                    table.policies.pop(policy, None)

    def _rename(self, stmt: Any) -> None:
        if stmt.renameType not in (ObjectType.OBJECT_TABLE, ObjectType.OBJECT_POLICY):
            return
        key = _relation_key(stmt.relation, _DEFAULT_SCHEMA)
        table = self._tables.get(key) if key is not None else None
        if key is None or table is None:
            return
        if stmt.renameType == ObjectType.OBJECT_TABLE:
            self._tables[key[0], stmt.newname] = self._tables.pop(key)
        elif (span := table.policies.pop(stmt.subname, None)) is not None:
            table.policies[stmt.newname] = span


def object_spans(text: str) -> ObjectSpans:
    """The spans of the objects `text` defines (none if it does not parse)."""
    spans = ObjectSpans()
    # As `schema_from_sql` reads it: psql meta-commands blanked, offsets kept,
    # and names resolved on the search path the SQL sets.
    try:
        text, commands = _split_psql_meta_commands(text)
        connects = _check_psql_meta_commands(commands)
        statements = pglast.parse_sql(text)
        model = _model_statements(statements, after=lambda raw: not connects or (
            (raw.stmt_location or 0) + raw.stmt_len if raw.stmt_len else len(text)
        ) >= connects[-1])
    except (pglast.parser.ParseError, SchemaSourceError):
        return spans
    for item in model:
        spans.replay(item.stmt, _statement_span(text, item.raw))
    return spans


def _statement_span(text: str, raw: Any) -> Span:
    loc = raw.stmt_location or 0
    # pglast's `stmt_location` can point at the whitespace / comment before the
    # statement: advance past them, so the span is the statement, not a license
    # header or the gap after the previous `;`.
    start = _skip_leading_noise(text, loc, len(text))
    # `stmt_len == 0` is a statement with no trailing `;`: it runs to the end
    # of the input.
    end = loc + raw.stmt_len if raw.stmt_len else len(text)
    while end > start and text[end - 1] in " \t\r\n":
        end -= 1
    return start, max(start, end)


def _skip_leading_noise(text: str, i: int, length: int) -> int:
    """Advance `i` past leading whitespace and SQL comments (`--`, `/* */`)."""
    while i < length:
        if text[i] in " \t\r\n":
            i += 1
        elif text.startswith("--", i):
            nl = text.find("\n", i)
            i = length if nl == -1 else nl + 1
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = length if close == -1 else close + 2
        else:
            break
    return i


class Position(NamedTuple):
    """A place in a text: 0-indexed line, and UTF-16 code units into it."""

    line: int
    character: int


class LineIndex:
    """Char offset → `Position`. Both LSP and SARIF (`columnKind`) count
    columns in UTF-16 code units, not Unicode code points."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._line_starts = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                self._line_starts.append(i + 1)

    def position(self, offset: int) -> Position:
        offset = max(0, min(offset, len(self._text)))
        line = bisect.bisect_right(self._line_starts, offset) - 1
        prefix = self._text[self._line_starts[line]:offset]
        return Position(line, len(prefix.encode("utf-16-le")) // 2)


def with_sources(
    violations: Sequence[Violation], files: Sequence[tuple[str, str]]
) -> list[Violation]:
    """`violations` with the file and lines of the object each names.

    `files` are the `(path, text)` inputs in the order they were read; they
    are one psql session, so they are read as one text. A finding keeps no
    source when the SQL does not define its object, or when that is in an
    input with no file to point at (`-`, a pipe).
    """
    if not violations or not any(_is_file(path) for path, _ in files):
        return list(violations)
    starts = [0]
    for _, text in files:
        starts.append(starts[-1] + len(text) + 1)
    find = object_spans("\n".join(text for _, text in files)).index()
    indexes: dict[int, LineIndex] = {}

    def source(violation: Violation) -> SourceLocation | None:
        span = find(violation)
        if span is None:
            return None
        n = bisect.bisect_right(starts, span[0]) - 1
        path, text = files[n]
        if not _is_file(path):
            return None
        if n not in indexes:
            indexes[n] = LineIndex(text)
        index = indexes[n]
        start = index.position(span[0] - starts[n])
        # A statement with no `;` at the end of its file runs into the next.
        own_end = min(span[1] - starts[n], len(text.rstrip()))
        end = index.position(max(own_end, span[0] - starts[n]))
        return SourceLocation(
            path=_report_path(path),
            start_line=start.line + 1, start_column=start.character + 1,
            end_line=end.line + 1, end_column=end.character + 1,
        )

    return [replace(v, source=source(v)) for v in violations]


def _is_file(path: str) -> bool:
    return path != "-" and os.path.isfile(path)  # `-` is stdin


def _report_path(path: str) -> str:
    """`path` as a report names it: relative to the repository, which GitHub
    matches it against, when it is in one; else absolute.

    A step may run in a subdirectory of the checkout (`working-directory:`),
    so Actions' own `GITHUB_WORKSPACE` comes before the current directory.
    """
    absolute = Path(os.path.abspath(path))
    for root in (os.environ.get("GITHUB_WORKSPACE"), os.getcwd()):
        if root:
            try:
                return absolute.relative_to(os.path.abspath(root)).as_posix()
            except ValueError:
                continue
    return absolute.as_posix()


__all__ = ["LineIndex", "ObjectSpans", "Position", "object_spans", "with_sources"]
