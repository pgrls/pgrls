"""SEC036 — Policy sub-select against auth.users with no user binding.

The exploit is a one-line omission. The correct shape:

    USING (EXISTS (SELECT 1 FROM auth.users
                   WHERE id = auth.uid()
                     AND raw_app_meta_data ->> 'role' = 'admin'))

— a per-user admin check. The buggy variant drops the
`id = auth.uid()` clause:

    USING (EXISTS (SELECT 1 FROM auth.users
                   WHERE raw_app_meta_data ->> 'role' = 'admin'))

— which evaluates to "is there ANY admin in the system?" rather than
"is the CALLING user an admin." If there's any admin at all, every
authenticated user who may read `auth.users` passes (without SELECT on
it, the query fails with `permission denied`). The SQL still parses, the test passes
when an admin is present in the test DB, the production exploit is
silent.

Severity is `error` because the bypass is deterministic and bypasses
the policy for every such user as soon as the sub-select's
condition is met for any single user-table row.

Detection walks policy USING / WITH CHECK ASTs for sub-selects that ask
"does any row match":

  - `EXISTS (SELECT … FROM auth.users …)`;
  - `(SELECT count(…) FROM auth.users …) > 0`, and the spellings that mean
    the same: `>= 1`, `<> 0`, the operands swapped, or the comparison inside
    the sub-select;
  - `<constant> IN (SELECT … FROM auth.users …)` / `= ANY (SELECT …)`.

If the sub-select reads a target table (default: `auth.users`) — top-level,
through a JOIN, in a derived table, a set-operation arm or a CTE — its quals
in those same places are searched for a caller-binding signal: by default
`auth.uid`, `auth.role`, `auth.jwt`, `current_user`, `session_user` or
`current_setting`, or a column carrying one (`WITH me AS (SELECT auth.uid()
AS uid) … JOIN me ON u.id = me.uid`). Absent any, the rule fires. What counts
as a binding is defined, with the reasons, in `pgrls.rules._auth_binding`,
which SEC052 shares.

Depth matters in both directions, and both were measured. A policy bound
only through `JOIN auth.users u ON … AND u.id = auth.uid()` — nothing in
the `WHERE` at all — is correctly silent. A call buried inside a *nested*
`EXISTS` / `ANY` / `ALL` body does NOT count as binding, even though it
sits lexically within the outer `WHERE`: it constrains that inner query,
not the row this sub-select returns, so such a policy still fires. One
exception, which the code implements and this rule relies on: a sub-select
that is *nothing but* the auth call — `id IN (SELECT auth.uid())` or
`id = ANY (SELECT auth.uid())` — does bind the caller, because its whole
result IS the caller's identity.

Beyond an `EXISTS` that names the table in its FROM clause, the rule abstains
in two more cases:

  - the caller is bound in the output column, which for `count` and `IN`
    decides the result: `count(*) FILTER (WHERE id = auth.uid() AND …)`;
  - the sub-select depends on the outer row (`WHERE u.id = docs.owner_id`).
    "Is this row's owner an admin" is not one answer for everybody.

An `EXISTS` naming the table directly does fire when it depends on the outer
row; it always has, and changing that is a separate decision.

Not covered, deliberately:

  - `owner_id IN (SELECT id FROM auth.users WHERE …)`: the left side is a
    column of the row, so the failure is "show rows whose owner is any admin",
    not "show all rows if any admin exists". Deferred to a separate rule.
  - any other left side of `IN` that is not a constant: `auth.uid() IN (SELECT
    id …)` is a correct check, and a project's own function may well be too.
  - `count` compared to anything else (`count(*) < 100`, a sign-up cap), other
    aggregates (`bool_or`), `ALL`, and `ARRAY(SELECT …)`.

Configuration: `[lint.rules.SEC036]` accepts:

  - `target_tables` (list[str]) — `schema.table` references whose
    use in such a sub-select triggers the user-binding check.
    Replaces the default `["auth.users"]`. Add project-specific
    user tables (e.g. `["auth.users", "public.profiles"]`).
  - `binding_functions` (list[str]) — function names whose presence
    in the sub-select's own quals (WHERE / HAVING / JOIN-ON /
    derived-table / CTE) counts as a caller-binding signal. Replaces the default
    `{auth.uid, auth.role, auth.jwt, current_user, session_user,
    current_setting}`.
  - `allowlist` (list[str]) — `schema.table.policy` IDs to exempt
    (e.g. an audit-write policy that genuinely wants to assert "any
    admin exists" rather than "this caller is an admin").

No auto-fix. The mechanical rewrite would be "add
`id = auth.uid() AND` to the WHERE clause", but `id` is not always
the user-key column name (some auth schemas use `user_id`,
`sub`, etc.), and prepending to an arbitrary BoolExpr risks
re-associating operator precedence. The finding message tells the
operator what to add; the edit is a single line.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from pglast.ast import (
    A_Const,
    A_Expr,
    ColumnRef,
    FuncCall,
    Integer,
    Node,
    SelectStmt,
    SQLValueFunction,
    String,
    SubLink,
    TypeCast,
)
from pglast.enums import A_Expr_Kind, SubLinkType

from pgrls.ast_utils import func_name_parts
from pgrls.model import Schema, policy_id
from pgrls.rules._allowlist import parse_policy_id_allowlist
from pgrls.rules._auth_binding import (
    DEFAULT_BINDING_FUNCTIONS as _DEFAULT_BINDING_FUNCTIONS,
)
from pgrls.rules._auth_binding import (
    AuthRead,
    Ctes,
    ReadAnalyzer,
    children,
    depends_on_outer_row,
)
from pgrls.violations import Severity, Violation


_DEFAULT_TARGET_TABLES: frozenset[tuple[str, str]] = frozenset({
    ("auth", "users"),
})


# Columns of Supabase's auth.users that a policy's own table may also have. An
# unqualified one inside a sub-select over auth.users is auth.users' column.
_AUTH_USERS_COLUMNS: frozenset[str] = frozenset({
    "id",
    "aud",
    "role",
    "email",
    "phone",
    "created_at",
    "updated_at",
    "deleted_at",
    "is_anonymous",
})


def _parse_target_tables(options: dict[str, Any]) -> set[tuple[str, str]]:
    raw = options.get("target_tables")
    if raw is None:
        return set(_DEFAULT_TARGET_TABLES)
    if not isinstance(raw, list) or not all(isinstance(s, str) for s in raw):
        raise TypeError(
            "[lint.rules.SEC036].target_tables must be a list of "
            '"schema.table" strings, e.g. ["auth.users", "public.profiles"]'
        )
    out: set[tuple[str, str]] = set()
    for entry in raw:
        parts = entry.split(".")
        if len(parts) != 2 or not all(parts):
            raise TypeError(
                "[lint.rules.SEC036].target_tables entries must be "
                f'"schema.table" (got {entry!r}); use the canonical '
                "schema-qualified form, not a bare table name"
            )
        # Postgres lowercases unquoted identifiers; the RangeVar's
        # schemaname / relname come from the parser in their stored
        # case, which matches the input here. Lowercase both sides
        # so case differences in user config don't silently miss.
        out.add((parts[0].lower(), parts[1].lower()))
    return out


def _parse_binding_functions(options: dict[str, Any]) -> set[str]:
    raw = options.get("binding_functions")
    if raw is None:
        return set(_DEFAULT_BINDING_FUNCTIONS)
    if not isinstance(raw, list) or not all(isinstance(s, str) for s in raw):
        raise TypeError(
            "[lint.rules.SEC036].binding_functions must be a list of "
            "function names (qualified or bare), e.g. "
            '["auth.uid", "current_setting"]'
        )
    return set(raw)


# `count(…) <op> <n>` that holds exactly when at least one row was counted.
_EXISTENCE_TESTS = frozenset({(">", 0), (">=", 1), ("<>", 0)})
_SWAPPED = {"<": ">", "<=": ">=", "<>": "<>"}


def _strip_casts(node: Any) -> Any:
    while isinstance(node, TypeCast):
        node = node.arg
    return node


def _int_value(node: Any) -> int | None:
    """An integer literal, also as Postgres deparses a cast one: `'0'::bigint`."""
    node = _strip_casts(node)
    if not isinstance(node, A_Const):
        return None
    if isinstance(node.val, Integer):
        return int(node.val.ival)
    if isinstance(node.val, String) and node.val.sval.isdecimal():
        return int(node.val.sval)
    return None


def _existence_tested(node: Any) -> Any:
    """`X` when `node` is `X > 0` or an equivalent, else None."""
    if not isinstance(node, A_Expr) or node.kind != A_Expr_Kind.AEXPR_OP:
        return None
    op = node.name[-1].sval
    if (op, _int_value(node.rexpr)) in _EXISTENCE_TESTS:
        return _strip_casts(node.lexpr)
    if (_SWAPPED.get(op), _int_value(node.lexpr)) in _EXISTENCE_TESTS:
        return _strip_casts(node.rexpr)
    return None


def _is_count(node: Any) -> bool:
    return (
        isinstance(node, FuncCall)
        and func_name_parts(node)[0] in ("count", "pg_catalog.count")
        and node.over is None
    )


def _sole_output(node: Any) -> Any:
    """The one output expression of a scalar sub-select, else None."""
    if (
        isinstance(node, SubLink)
        and node.subLinkType == SubLinkType.EXPR_SUBLINK
        and isinstance(node.subselect, SelectStmt)
        and len(node.subselect.targetList or ()) == 1
    ):
        return node.subselect.targetList[0].val
    return None


def _is_constant(node: Any) -> bool:
    """True if nothing in `node` can vary by row or by caller."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, (ColumnRef, FuncCall, SQLValueFunction, SubLink)):
            return False
        stack.extend(children(n))
    return True


@dataclass(frozen=True)
class _AnyRowCheck:
    """A sub-select asking "does any row match"."""

    # How the finding message shows it.
    shape: str
    is_exists: bool
    select: SelectStmt
    read: AuthRead

    def is_unbound(self, outer_columns: set[str]) -> bool:
        """True if it reads a target table and gives everyone one answer."""
        if not self.read.targets or self.read.binds:
            return False
        if self.is_exists and self.read.direct:
            return True
        # EXISTS ignores its output columns; count and IN are decided by them.
        if self.read.projects_caller and not self.is_exists:
            return False
        return not depends_on_outer_row(self.select, outer_columns)


def _match_shape(node: Any) -> tuple[str, bool, SelectStmt] | None:
    """`_AnyRowCheck`'s first three fields if `node` is one, else None."""
    if isinstance(node, SubLink) and isinstance(node.subselect, SelectStmt):
        if node.subLinkType == SubLinkType.EXISTS_SUBLINK:
            return "EXISTS (SELECT ... FROM {} ...)", True, node.subselect
        if node.subLinkType == SubLinkType.ANY_SUBLINK:
            if _is_constant(node.testexpr):
                shape = "<constant> IN (SELECT ... FROM {} ...)"
                return shape, False, node.subselect
        elif _is_count(_existence_tested(_sole_output(node))):
            shape = "(SELECT count(...) > 0 FROM {} ...)"
            return shape, False, node.subselect
        return None
    counted = _existence_tested(node)
    if _is_count(_strip_casts(_sole_output(counted))):
        return "(SELECT count(...) FROM {} ...) > 0", False, counted.subselect
    return None


def _any_row_checks(
    tree: Any, analyzer: ReadAnalyzer
) -> Iterator[_AnyRowCheck]:
    """Every "does any row match" sub-select in `tree`, nested ones included.

    The walk carries the CTEs in scope, because a nested sub-select may name
    one that an enclosing query defines.
    """

    def walk(n: Any, ctes: Ctes) -> Iterator[_AnyRowCheck]:
        if isinstance(n, (list, tuple)):
            for item in n:
                yield from walk(item, ctes)
        elif isinstance(n, Node):
            found = _match_shape(n)
            if found is not None:
                yield _AnyRowCheck(*found, analyzer.analyze(found[2], ctes))
            if isinstance(n, SelectStmt):
                ctes = analyzer.with_ctes(n, ctes)
            for name in n:
                yield from walk(getattr(n, name, None), ctes)

    yield from walk(tree, {})


class SEC036:
    id: str = "SEC036"
    severity: Severity = "error"
    title: str = "Policy sub-select against auth.users has no caller binding"

    def check(
        self, schema: Schema, options: dict[str, Any]
    ) -> list[Violation]:
        target_tables = _parse_target_tables(options)
        analyzer = ReadAnalyzer(
            target_tables, _parse_binding_functions(options)
        )
        allowlist = parse_policy_id_allowlist("SEC036", options)
        target_columns = {
            column
            for t in schema.tables
            if (t.schema.lower(), t.name.lower()) in target_tables
            for column in t.columns
        }
        if ("auth", "users") in target_tables:
            # Rarely among the scanned schemas, so not in `schema.tables`.
            target_columns |= _AUTH_USERS_COLUMNS

        out: list[Violation] = []
        for table in schema.tables:
            # In hand-written SQL a bare name inside a sub-select may be a
            # column of the policy's table — unless a target table has it.
            outer_columns = set(table.columns) - target_columns
            for policy in table.policies:
                pid = policy_id(table, policy)
                if pid in allowlist:
                    continue
                trees = (policy.using_ast, policy.with_check_ast)
                # One finding per policy, naming the first offender: every
                # further one needs the same fix.
                check = next(
                    (
                        c
                        for c in _any_row_checks(trees, analyzer)
                        if c.is_unbound(outer_columns)
                    ),
                    None,
                )
                if check is None:
                    continue
                rv = check.read.targets[0]
                target = f"{rv.schemaname}.{rv.relname}"
                out.append(
                    Violation(
                        rule_id="SEC036",
                        severity="error",
                        title=self.title,
                        message=(
                            f"Policy {policy.name!r} on "
                            f"{table.qualified_name} checks "
                            f"`{check.shape.format(target)}` without "
                            "binding the calling user — no reference to "
                            "auth.uid() / current_user / "
                            "current_setting('request.jwt....', ...) etc. "
                            "As written it asks 'does any row in "
                            f"{target} match these criteria', not 'does THIS "
                            "user match' — so the policy passes for every "
                            f"user who may read {target} as soon as a single "
                            "matching row exists there. Add `id = auth.uid()` "
                            "(or your project's caller-binding predicate) to "
                            "the sub-select's WHERE clause."
                        ),
                        location=pid,
                    )
                )
        return out
