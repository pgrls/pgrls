"""Shared caller-binding analysis for auth-table reads.

The question "does this SELECT read a sensitive auth table (``auth.users``)
*without* constraining the read to the calling user" recurs in more than one
rule:

* **SEC036** asks it of a policy's sub-select — ``EXISTS (SELECT ... FROM
  auth.users ...)`` and its equivalents — an unbound admin-any check.
* **SEC052** asks it of a *view body* that selects from ``auth.users`` and is
  exposed over the API — an unbound read leaks every user's row.

`analyze_read` answers both halves in ONE walk over a ``SelectStmt``:

1. **targets** — which target tables the FROM clause reads, through JOINs,
   derived tables, set-operation arms and CTEs.
2. **binds** — whether a qual (WHERE / HAVING / JOIN ``ON`` / ``USING``) in any
   of those same places constrains the read to the caller.

One walk, because the two must agree on what they look at: a target found
somewhere the binding scan does not look makes a correctly bound read
false-fire, which is what a CTE-aware target scan alone would have done.

What counts as a binding, in a qual:

* a binding auth call (``auth.uid()`` etc.) directly in it, or on the left of
  an ``IN`` / ``ANY`` / ``ALL``;
* a scalar sub-select that uses one (``id = (SELECT auth.uid())``);
* ``IN (SELECT auth.uid())`` / ``= ANY (SELECT auth.uid())`` — only when the
  sub-select's single output column IS the caller's identity;
* a column that carries one: ``WITH me AS (SELECT auth.uid() AS uid) ... JOIN
  me ON u.id = me.uid``, or the same through a derived table or a function in
  FROM. Merely projecting the call binds nothing; a qual has to use it.

An auth call buried in a nested EXISTS / ANY / ALL body does NOT count: it
constrains that inner query, not the row this read returns, and counting it
would hide a real admin-any leak.

The binding signal is presence-based. It does not check that the call is
compared to the right column, that the JOIN is an inner one, or that every arm
of a set operation is bound; each of those errs towards silence.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pglast.ast import (
    A_Star,
    ColumnRef,
    FuncCall,
    JoinExpr,
    Node,
    RangeFunction,
    RangeSubselect,
    RangeVar,
    SelectStmt,
    String,
    SubLink,
    TypeCast,
)
from pglast.enums import SetOperation, SubLinkType

from pgrls.ast_utils import find_func_calls, func_name_parts

# The default caller-binding signals: a reference to any of these in a qual
# means the read is constrained to the calling session, not "any row".
DEFAULT_BINDING_FUNCTIONS: frozenset[str] = frozenset({
    "auth.uid",
    "auth.role",
    "auth.jwt",
    "current_user",
    "session_user",
    "current_setting",
})


@dataclass(frozen=True)
class _Column:
    """One output column: its name, and whether it carries the caller."""

    # None: a name we don't work out (`?column?`, `case`, …).
    name: str | None
    bound: bool


@dataclass(frozen=True)
class AuthRead:
    """What a SELECT reads from the target tables, and whether it is bound."""

    # Target tables read in FROM directly, or through JOINs / derived tables.
    direct: tuple[RangeVar, ...] = ()
    # Target tables reached only by naming a CTE that reads them.
    via_cte: tuple[RangeVar, ...] = ()
    # True when a qual constrains the read to the calling user.
    binds: bool = False
    columns: tuple[_Column, ...] = ()
    # False when a `*` hides how many columns there are, so that position
    # says nothing. Postgres expands `*` in a stored policy or view; only
    # hand-written SQL (`--sql-file`) still has one.
    positional: bool = True

    @property
    def targets(self) -> tuple[RangeVar, ...]:
        return self.direct + self.via_cte

    @property
    def projects_caller(self) -> bool:
        """True when some output column carries the caller's identity."""
        return any(c.bound for c in self.columns)


@dataclass
class _Cte:
    """A CTE definition, analyzed the first time something names it.

    Lazily, because an unreferenced CTE contributes neither a target nor a
    binding, and only once, because in a chain of CTEs each naming the
    previous one twice the work would double at every step.
    """

    query: Any
    visible: Ctes
    scopes: _Scopes
    colnames: tuple[str, ...]
    read: AuthRead | None = None
    in_progress: bool = False


Ctes = Mapping[str, _Cte]
_NO_CTES: Ctes = {}

# FROM-item alias -> its columns, innermost query level first.
_Scope = dict[str, tuple[_Column, ...]]
_Scopes = tuple[_Scope, ...]


def _strings(nodes: Any) -> tuple[str, ...]:
    return tuple(n.sval for n in nodes or () if isinstance(n, String))


def _rename(
    columns: tuple[_Column, ...], positional: bool, names: tuple[str, ...]
) -> tuple[_Column, ...]:
    """Apply a column alias list: `WITH me(x) AS …`, `… AS m(x)`."""
    if not names:
        return columns
    if positional:
        return (
            *(
                _Column(name, col.bound)
                for name, col in zip(names, columns, strict=False)
            ),
            *columns[len(names):],
        )
    # Which column got which name is unknown: if any carries the caller, take
    # each to.
    bound = any(c.bound for c in columns)
    return (*(_Column(name, bound) for name in names), *columns)


def _output_name(expr: Any) -> str | None:
    """The name Postgres gives an unaliased output column, when simple."""
    if isinstance(expr, ColumnRef):
        names = _strings(expr.fields)
        return names[-1] if names else None
    if isinstance(expr, FuncCall):
        return func_name_parts(expr)[1]
    if isinstance(expr, TypeCast):
        return _output_name(expr.arg)
    if (
        isinstance(expr, SubLink)
        and expr.subLinkType == SubLinkType.EXPR_SUBLINK
        and isinstance(expr.subselect, SelectStmt)
        and expr.subselect.targetList
    ):
        target = expr.subselect.targetList[0]
        return target.name or _output_name(target.val)
    return None


def children(node: Any) -> Iterable[Any]:
    """The fields of a node, or the items of a list of nodes."""
    if isinstance(node, (list, tuple)):
        return node
    if isinstance(node, Node):
        return [getattr(node, name, None) for name in node]
    return ()


@dataclass
class ReadAnalyzer:
    """`analyze_read` with the target tables and binding calls fixed."""

    target_tables: set[tuple[str, str]]
    binding_functions: set[str]

    def analyze(
        self, sel: Any, ctes: Ctes = _NO_CTES, scopes: _Scopes = ()
    ) -> AuthRead:
        """Analyze `sel`; `ctes` are the CTEs an enclosing query defines."""
        if not isinstance(sel, SelectStmt):
            return AuthRead()
        visible = self.with_ctes(sel, ctes, scopes)
        if sel.op != SetOperation.SETOP_NONE:
            left = self.analyze(sel.larg, visible, scopes)
            right = self.analyze(sel.rarg, visible, scopes)
            return AuthRead(
                direct=left.direct + right.direct,
                via_cte=left.via_cte + right.via_cte,
                binds=left.binds or right.binds,
                columns=self._merge_rows(left.columns, right.columns),
                positional=left.positional and right.positional,
            )

        # The scope is filled in as FROM items are read, left to right, so a
        # LATERAL item sees the ones before it.
        scope: _Scope = {}
        inner: _Scopes = (scope, *scopes)
        reads = [
            self._from_item(item, visible, scope, inner)
            for item in sel.fromClause or ()
        ]
        binds = any(r.binds for r in reads) or any(
            self._expr_binds(qual, visible, inner)
            for qual in (sel.whereClause, sel.havingClause)
        )
        columns, positional = self._output(sel, visible, inner)
        return AuthRead(
            direct=tuple(rv for r in reads for rv in r.direct),
            via_cte=tuple(rv for r in reads for rv in r.via_cte),
            binds=binds,
            columns=columns,
            positional=positional,
        )

    def with_ctes(self, sel: Any, outer: Ctes, scopes: _Scopes = ()) -> Ctes:
        """The CTEs visible inside `sel`: its own WITH list over `outer`."""
        with_clause = getattr(sel, "withClause", None)
        if with_clause is None:
            return outer
        visible = dict(outer)
        for cte in with_clause.ctes or ():
            # Under RECURSIVE a CTE may name itself and later ones; otherwise
            # only earlier ones, and its own name means whatever is outside.
            sees = visible if with_clause.recursive else dict(visible)
            visible[cte.ctename] = _Cte(
                query=cte.ctequery,
                visible=sees,
                scopes=scopes,
                colnames=_strings(cte.aliascolnames),
            )
        return visible

    def _cte_read(self, cte: _Cte) -> AuthRead:
        if cte.read is not None:
            return cte.read
        if cte.in_progress:
            # The recursive term: it adds nothing the rest does not.
            return AuthRead()
        cte.in_progress = True
        read = self.analyze(cte.query, cte.visible, cte.scopes)
        cte.in_progress = False
        cte.read = AuthRead(
            # Each table once: naming a CTE twice, in a chain of them, would
            # double the list at every step.
            via_cte=tuple({
                (rv.schemaname, rv.relname): rv for rv in read.targets
            }.values()),
            binds=read.binds,
            columns=_rename(read.columns, read.positional, cte.colnames),
            positional=read.positional,
        )
        return cte.read

    def _is_target(self, rv: RangeVar) -> bool:
        # `schemaname` is None for unqualified references (`FROM users`) —
        # those default to whatever's on the caller's `search_path`. We
        # can't statically tell whether an unqualified `users` resolves to
        # `auth.users` or `public.users`, so we require an explicit
        # `auth.users` qualification. (Users who want bare-`users` matching
        # can add `["public.users"]` etc. to target_tables.)
        return (
            rv.schemaname is not None
            and (rv.schemaname.lower(), rv.relname.lower())
            in self.target_tables
        )

    def _from_item(
        self, item: Any, ctes: Ctes, scope: _Scope, scopes: _Scopes
    ) -> AuthRead:
        """Read one FROM item, adding its columns to `scope`."""
        alias = getattr(item, "alias", None)
        aliasname = alias.aliasname if alias is not None else None
        colnames = _strings(alias.colnames) if alias is not None else ()

        if isinstance(item, RangeVar):
            cte = ctes.get(item.relname) if item.schemaname is None else None
            if cte is not None:
                read = self._cte_read(cte)
                scope[aliasname or item.relname] = _rename(
                    read.columns, read.positional, colnames
                )
                return read
            scope[aliasname or item.relname] = ()
            return AuthRead(direct=(item,) if self._is_target(item) else ())

        if isinstance(item, RangeSubselect):
            read = self.analyze(item.subquery, ctes, scopes)
            # An unaliased one is legal from PG16 on; its columns can only be
            # named bare, so any key that no qualifier can match will do.
            scope[aliasname or f"\0{len(scope)}"] = _rename(
                read.columns, read.positional, colnames
            )
            return read

        if isinstance(item, RangeFunction):
            # `JOIN auth.uid() me ON u.id = me`: whatever the function
            # returns came from the caller.
            if self._expr_binds(item.functions, ctes, scopes):
                calls = [
                    func_name_parts(f)[1]
                    for group in item.functions or ()
                    for f in group or ()
                    if isinstance(f, FuncCall)
                ]
                names = {
                    *colnames,
                    *(c.colname for c in item.coldeflist or ()),
                    *([aliasname] if aliasname else [c for c in calls if c]),
                }
                scope[aliasname or (calls[0] if calls else None) or "\0"] = (
                    tuple(_Column(n, True) for n in sorted(names))
                )
            return AuthRead()

        if isinstance(item, JoinExpr):
            sides: list[AuthRead] = []
            side_columns: list[_Column] = []
            for arm in (item.larg, item.rarg):
                before = set(scope)
                sides.append(self._from_item(arm, ctes, scope, scopes))
                side_columns += [
                    c for k in scope if k not in before for c in scope[k]
                ]
            if aliasname:
                scope[aliasname] = tuple(side_columns)
            using = _strings(item.usingClause)
            on_caller = any(
                c.bound and (item.isNatural or c.name in using)
                for c in side_columns
            )
            return AuthRead(
                direct=sides[0].direct + sides[1].direct,
                via_cte=sides[0].via_cte + sides[1].via_cte,
                binds=(
                    sides[0].binds
                    or sides[1].binds
                    or on_caller
                    or self._expr_binds(item.quals, ctes, scopes)
                ),
            )
        return AuthRead()

    def _output(
        self, sel: SelectStmt, ctes: Ctes, scopes: _Scopes
    ) -> tuple[tuple[_Column, ...], bool]:
        if sel.valuesLists:
            columns: tuple[_Column, ...] = ()
            for row in sel.valuesLists:
                columns = self._merge_rows(columns, tuple(
                    _Column(
                        f"column{i}", self._expr_binds(value, ctes, scopes)
                    )
                    for i, value in enumerate(row, start=1)
                ))
            return columns, True

        out: list[_Column] = []
        positional = True
        for target in sel.targetList or ():
            expr = target.val
            if (
                isinstance(expr, ColumnRef)
                and expr.fields
                and isinstance(expr.fields[-1], A_Star)
            ):
                positional = False
                qualifier = _strings(expr.fields)[-1:]
                for alias, cols in scopes[0].items():
                    if not qualifier or alias == qualifier[0]:
                        out.extend(cols)
                continue
            out.append(_Column(
                target.name or _output_name(expr),
                self._expr_binds(expr, ctes, scopes),
            ))
        if not positional:
            # Order means nothing now, and `SELECT *` over a self-joined CTE
            # would double the list at every step of a chain.
            out = list(dict.fromkeys(out))
        return tuple(out), positional

    @staticmethod
    def _merge_rows(
        left: tuple[_Column, ...], right: tuple[_Column, ...]
    ) -> tuple[_Column, ...]:
        """Columns of a set operation / VALUES list: the left names win, and
        a column carries the caller if it does in either."""
        if not left:
            return right
        return tuple(
            _Column(
                col.name, col.bound or (i < len(right) and right[i].bound)
            )
            for i, col in enumerate(left)
        )

    @staticmethod
    def _column_is_bound(ref: ColumnRef, scopes: _Scopes) -> bool:
        names = _strings(ref.fields)
        if not names or len(names) != len(ref.fields):
            return False
        *qualifier, name = names
        for scope in scopes:
            if qualifier:
                if qualifier[-1] in scope:
                    return any(
                        c.bound and c.name == name
                        for c in scope[qualifier[-1]]
                    )
            elif any(
                c.bound and c.name == name
                for cols in scope.values()
                for c in cols
            ):
                return True
        return False

    def _expr_binds(self, expr: Any, ctes: Ctes, scopes: _Scopes) -> bool:
        """True if `expr` uses the caller's identity — see the module
        docstring for what counts."""
        if expr is None:
            return False
        if find_func_calls(
            expr, self.binding_functions, exclude_sublinks=True
        ):
            return True

        def sublink_binds(link: SubLink) -> bool:
            if link.subLinkType == SubLinkType.EXPR_SUBLINK:
                if find_func_calls(link.subselect, self.binding_functions):
                    return True
                read = self.analyze(link.subselect, ctes, scopes)
                return read.binds or read.projects_caller
            if link.subLinkType == SubLinkType.ANY_SUBLINK:
                read = self.analyze(link.subselect, ctes, scopes)
                return len(read.columns) == 1 and read.projects_caller
            return False

        # A stack, not recursion: a long `a || b || …` nests one level per
        # operator.
        stack = [expr]
        while stack:
            n = stack.pop()
            if isinstance(n, ColumnRef):
                if self._column_is_bound(n, scopes):
                    return True
            elif isinstance(n, SubLink):
                if sublink_binds(n):
                    return True
                stack.append(n.testexpr)
            else:
                stack.extend(children(n))
        return False


def analyze_read(
    sel: Any,
    target_tables: set[tuple[str, str]],
    binding_functions: set[str],
) -> AuthRead:
    """What the SelectStmt `sel` reads from `target_tables`, and whether the
    read is constrained to the calling user."""
    return ReadAnalyzer(target_tables, binding_functions).analyze(sel)


def _declared_names(from_clause: Any) -> set[str]:
    """Names a column in this query level can be qualified with."""
    names: set[str] = set()

    def visit(item: Any) -> None:
        alias = getattr(item, "alias", None)
        if alias is not None and alias.aliasname:
            names.add(alias.aliasname)
        elif isinstance(item, RangeVar):
            names.add(item.relname)
        elif isinstance(item, RangeFunction):
            for group in item.functions or ():
                for f in group or ():
                    name = func_name_parts(f)[1]
                    if name:
                        names.add(name)
        if isinstance(item, JoinExpr):
            using = getattr(item, "join_using_alias", None)
            if using is not None and using.aliasname:
                names.add(using.aliasname)
            visit(item.larg)
            visit(item.rarg)

    for item in from_clause or ():
        visit(item)
    return names


def depends_on_outer_row(sel: Any, outer_columns: set[str]) -> bool:
    """True if `sel` refers to a column of an enclosing query.

    Unlike `ast_utils.subselect_is_correlated`, this looks at every level —
    CTE bodies, derived tables, set-operation arms, nested sub-links — each
    against the names declared there and further out.

    Postgres qualifies every column inside a stored policy's sub-select, so a
    qualifier nothing in `sel` declares is an outer reference. In hand-written
    SQL a bare name may be either; one found in `outer_columns` is taken to be
    outer.
    """
    stack: list[tuple[Any, frozenset[str]]] = [(sel, frozenset())]
    while stack:
        n, declared = stack.pop()
        if isinstance(n, SelectStmt):
            declared = declared | _declared_names(n.fromClause)
        elif isinstance(n, ColumnRef):
            names = _strings(n.fields)
            if len(names) < len(n.fields):  # `*` or `t.*`
                outer = bool(names) and names[-1] not in declared
            elif len(names) == 1:
                outer = names[0] in outer_columns and names[0] not in declared
            else:
                outer = names[-2] not in declared
            if outer:
                return True
            continue
        stack.extend((child, declared) for child in children(n))
    return False
