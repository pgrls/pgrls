"""SEC050 — Supabase Storage policy not scoped to a bucket (cross-bucket access).

In Supabase Storage, *all* object access is enforced by RLS policies on the
single table ``storage.objects``; the bucket a row belongs to is the
``bucket_id`` column. Supabase's own guidance is explicit: "your RLS policy
must explicitly specify the ``bucket_id`` condition … preventing cross-bucket
access." A permissive policy that authorizes by owner or path but **omits a
``bucket_id`` predicate** therefore applies uniformly to *every* bucket — a
caller authorized for one bucket can read (or write) objects in another.

```sql
-- FOOTGUN: scopes by the per-user folder but not the bucket, so it authorizes
-- that folder in EVERY bucket, not just `avatars`.
CREATE POLICY user_files ON storage.objects FOR SELECT TO authenticated
    USING ((storage.foldername(name))[1] = auth.uid()::text);

-- SAFE: the bucket_id predicate confines it to one bucket.
CREATE POLICY user_files ON storage.objects FOR SELECT TO authenticated
    USING (bucket_id = 'avatars'
           AND (storage.foldername(name))[1] = auth.uid()::text);
```

SEC050 has three emissions. The last is a per-TABLE ``info`` note, emitted
only on an offline input that carries Storage policies but no column list
(the table is extension-managed in Supabase, so a migrations-only
``--sql-file`` has no ``CREATE TABLE`` for it): the rule cannot tell whether
those policies are bucket-scoped, and a silent abstain there was a false
CLEAN. The main emission fires (``warning``) once per permissive
``storage.objects`` policy whose
**row-reach clause** — the ``USING`` of a SELECT/UPDATE/DELETE/ALL policy, the
``WITH CHECK`` of an INSERT policy — has a non-trivial predicate that does not
reference ``bucket_id``. (Checking the row-reach clause specifically catches an
``ALL`` policy that scopes the bucket only in ``WITH CHECK`` while its ``USING``
reads across every bucket.)

The converse is the write-side emission: ``USING`` names the bucket and an
explicit ``WITH CHECK``, which replaces it for the new row, does not. It fires
only where Postgres lets the write through (measured):

* ``FOR ALL`` — an ``INSERT`` without ``RETURNING`` is checked against
  ``WITH CHECK`` alone, so it can put an object in any bucket.
* ``FOR UPDATE`` — an ``UPDATE`` that reads a column (any ``WHERE``) also
  checks the new row against the read policies. So it can move an object only
  to a bucket that another ``SELECT`` / ``ALL`` policy for the same role lets
  the caller read: one that names no bucket, or names a different one. With no
  such policy only an ``UPDATE`` that reads no column gets through, and SEC050
  stays silent, as SEC040 does. It also stays silent when it cannot tell which
  buckets a policy names.

Both emissions are deliberately narrow to stay low-FP:

* A literal ``USING (true)`` / ``WITH CHECK (true)`` is ceded to
  [SEC008](#rule-sec008) / [SEC028](#rule-sec028) (the "admits everything"
  rules — SEC006 is the *absent*-WITH CHECK rule and skips a policy that has
  one) — this rule targets the subtler case of a policy that *does* scope by
  something, just not by bucket.
* If any **restrictive** policy on ``storage.objects`` constrains ``bucket_id``,
  the table is bucket-floored regardless of the permissive policies, so the
  row-reach emission stays silent. The write-side one asks more: the
  restrictive policy must cover the command and the role, and name the
  bucket in the clause that checks the new row.
* It only looks at ``storage.objects`` (the Supabase convention), so a database
  with no ``storage`` schema produces no findings. ``storage.buckets``
  (bucket-level RLS) is out of scope for this v1.

Any reference to the table's own ``bucket_id`` is taken as bucket-aware. A
*non-confining* mention (``bucket_id IS NOT NULL``) is therefore a deliberate
accepted false negative: detecting only confining equality forms would over-fit
and raise FP risk across the many legitimate shapes (``bucket_id = ANY(...)``,
``IN (SELECT …)``, ``= current_setting(...)`` — and ``IN`` is normalised to
``= ANY(ARRAY[...])`` by ``pg_get_expr``).

Pure rule logic over already-captured policy data — no introspection or snapshot
change. No auto-fix (pgrls cannot know the intended bucket). Allowlist a policy
id in ``[lint.rules.SEC050]`` for a deliberately single-bucket or cross-bucket
deployment.
"""
from __future__ import annotations

from typing import Any

from pglast.ast import A_ArrayExpr, A_Const, A_Expr, BoolExpr, ColumnRef, String, TypeCast
from pglast.enums import A_Expr_Kind, BoolExprType

from pgrls.ast_utils import (
    extract_column_refs,
    is_literal_false,
    is_literal_true,
    own_column_ref,
)
from pgrls.model import Policy, Schema, Table
from pgrls.rules._allowlist import parse_policy_id_allowlist
from pgrls.violations import Severity, Violation

_STORAGE_SCHEMA = "storage"
_STORAGE_OBJECTS = "objects"
_BUCKET_COLUMN = "bucket_id"


def _references_bucket_id(ast: Any, table: Table) -> bool:
    """Does the predicate reference ``storage.objects``'s own ``bucket_id``?

    Resolves each ref against the table's own columns (`own_column_ref` handles
    bare / `objects.bucket_id` / `storage.objects.bucket_id`, and rejects a
    *different* table's `b.bucket_id`), and skips sublinks — so a `bucket_id`
    column belonging to some other table reached through a subquery (e.g.
    ``EXISTS (SELECT 1 FROM buckets b WHERE b.bucket_id = …)``) does NOT count
    as confining the policy's own rows.
    """
    if ast is None:
        return False
    return any(
        own_column_ref(ref, table) == _BUCKET_COLUMN
        for ref in extract_column_refs(ast, exclude_sublinks=True)
    )


def _policy_scopes_bucket(policy: Policy, table: Table) -> bool:
    """The policy mentions own ``bucket_id`` in either clause → bucket-aware."""
    return _references_bucket_id(
        policy.using_ast, table
    ) or _references_bucket_id(policy.with_check_ast, table)


def _command_clause(policy: Policy) -> Any:
    """The clause whose predicate gates which bucket's rows the command reaches.

    INSERT is gated by ``WITH CHECK``; every other command's row reach is gated
    by ``USING``.
    """
    if policy.command == "INSERT":
        return policy.with_check_ast
    return policy.using_ast


def _may_reference_bucket_id(ast: Any, sql: str | None, table: Table) -> bool:
    """Could the predicate depend on the row's own ``bucket_id``, sub-selects
    and whole-row references (``f(objects.*)``) included?"""
    refs = extract_column_refs(ast)
    return (
        (table.name,) in refs
        or f"{table.name}.*" in (sql or "")
        or any(own_column_ref(ref, table) == _BUCKET_COLUMN for ref in refs)
    )


def _text_literal(node: Any) -> str | None:
    while isinstance(node, TypeCast):
        node = node.arg
    if isinstance(node, A_Const) and isinstance(node.val, String):
        return str(node.val.sval)
    return None


def _named_buckets(node: Any, table: Table) -> frozenset[str] | None:
    """The buckets the predicate confines rows to, from a top-level
    ``bucket_id = 'x'`` or ``bucket_id IN ('x', 'y')``; None when unknown."""
    if isinstance(node, BoolExpr) and node.boolop == BoolExprType.AND_EXPR:
        known = [
            b for b in (_named_buckets(a, table) for a in node.args) if b is not None
        ]
        return frozenset.intersection(*known) if known else None
    if not isinstance(node, A_Expr) or [n.sval for n in node.name or ()] != ["="]:
        return None
    left, right = node.lexpr, node.rexpr
    if _is_bucket_id(right, table):
        left, right = right, left
    if not _is_bucket_id(left, table):
        return None
    if node.kind == A_Expr_Kind.AEXPR_OP:
        values = [right]
    elif node.kind in (A_Expr_Kind.AEXPR_OP_ANY, A_Expr_Kind.AEXPR_IN):
        while isinstance(right, TypeCast):
            right = right.arg
        if isinstance(right, A_ArrayExpr):
            right = right.elements
        if not isinstance(right, (list, tuple)):
            return None
        values = list(right)
    else:
        return None
    names = [_text_literal(v) for v in values]
    return None if None in names else frozenset(n for n in names if n is not None)


def _is_bucket_id(node: Any, table: Table) -> bool:
    while isinstance(node, TypeCast):
        node = node.arg
    return isinstance(node, ColumnRef) and _references_bucket_id(node, table)


def _applies_to(policy: Policy, role: str) -> bool:
    return "PUBLIC" in policy.roles or role in policy.roles


def _floored(table: Table, role: str, command: str) -> bool:
    """Does a restrictive policy check the bucket of a row ``role`` writes with
    ``command``? Reads count for UPDATE: they check the new row too."""
    for floor in table.policies:
        if floor.permissive or not _applies_to(floor, role):
            continue
        clauses = []
        if floor.command in ("ALL", command):
            if floor.with_check_ast is not None:
                clauses.append((floor.with_check_ast, floor.with_check_sql))
            else:
                clauses.append((floor.using_ast, floor.using_sql))
        if command == "UPDATE" and floor.command in ("ALL", "SELECT"):
            clauses.append((floor.using_ast, floor.using_sql))
        if any(_may_reference_bucket_id(ast, sql, table) for ast, sql in clauses):
            return True
    return False


def _movable_to(policy: Policy, table: Table, role: str) -> set[str]:
    """Where an ordinary UPDATE by ``role`` under ``policy`` can move an object
    ("" for any bucket). Empty when the read policies keep it in its bucket,
    when a restrictive policy bars the UPDATE, or when that is not known."""
    source = _named_buckets(policy.using_ast, table)
    for floor in table.policies:
        if (
            not floor.permissive
            and floor.command in ("ALL", "UPDATE")
            and _applies_to(floor, role)
        ):
            kept = _named_buckets(floor.using_ast, table)
            if kept is not None and source is not None and not kept & source:
                return set()  # no object of these buckets can be updated
    sees_source = policy.command == "ALL"
    targets: set[str] = set()
    for reader in table.policies:
        if (
            not reader.permissive
            or reader.command not in ("SELECT", "ALL")
            or reader is policy
            or reader.using_ast is None
            or is_literal_false(reader.using_ast)
            or not _applies_to(reader, role)
        ):
            continue
        if not _may_reference_bucket_id(reader.using_ast, reader.using_sql, table):
            return {""}
        buckets = _named_buckets(reader.using_ast, table)
        if buckets is None or source is None or buckets & source:
            sees_source = True
        if buckets is not None and source is not None:
            targets |= buckets - source
    return targets if sees_source else set()


def _write_escape(policy: Policy, table: Table) -> str | None:
    """How a policy whose USING names the bucket still lets a caller write an
    object into another one, in words; None when it does not."""
    check = policy.with_check_ast
    if (
        policy.command not in ("ALL", "UPDATE")
        or check is None  # Postgres reuses USING
        or is_literal_true(check)  # SEC020 territory
        or is_literal_false(check)
        or _may_reference_bucket_id(check, policy.with_check_sql, table)
    ):
        return None
    roles = set(policy.roles)
    if "PUBLIC" in roles:
        # Every role, so also each one another policy singles out.
        roles.update(r for p in table.policies for r in p.roles)
    ways = []
    if policy.command == "ALL" and not all(
        _floored(table, role, "INSERT") for role in roles
    ):
        ways.append("INSERT an object into any bucket")
    targets: set[str] = set()
    for role in roles:
        if not _floored(table, role, "UPDATE"):
            targets |= _movable_to(policy, table, role)
    if targets:
        names = ", ".join(repr(t) for t in sorted(targets))
        where = "any bucket" if "" in targets else f"bucket {names}"
        ways.append(f"move an object to {where} with an UPDATE")
    return " and ".join(ways) or None


class SEC050:
    id: str = "SEC050"
    severity: Severity = "warning"
    title: str = "Storage policy not scoped to a bucket (cross-bucket access)"

    def check(self, schema: Schema, options: dict[str, Any]) -> list[Violation]:
        allowlist = parse_policy_id_allowlist("SEC050", options)
        out: list[Violation] = []
        for table in schema.tables:
            if not (
                table.schema == _STORAGE_SCHEMA
                and table.name == _STORAGE_OBJECTS
            ):
                continue
            if _BUCKET_COLUMN not in table.columns:
                # Without the column list, a `bucket_id` reference cannot be
                # resolved to an own column, so every policy would look
                # unscoped. This happens offline when a ``--sql-file`` lints
                # only ``CREATE POLICY ON storage.objects`` with no
                # ``CREATE TABLE`` (the table is extension-managed in Supabase).
                # Abstain from the per-policy verdict rather than
                # false-positive — but say so: a silent abstain here was a
                # false CLEAN on exactly the Supabase-migrations input this
                # rule exists for, and it did not appear in `skipped_rules`
                # either. One info note per table, never a per-policy finding.
                if table.policies:
                    out.append(
                        Violation(
                            rule_id="SEC050",
                            severity="info",
                            title=self.title,
                            message=(
                                f"{table.qualified_name} has Storage policies "
                                "but no column list here, so SEC050 cannot "
                                "tell whether they are scoped to a bucket "
                                "(offline input without the extension-managed "
                                "CREATE TABLE). Declare a stub "
                                "`CREATE TABLE storage.objects (id uuid, "
                                "bucket_id text, name text, owner uuid);` "
                                "in the input, or run against a live "
                                "database / snapshot, to get a verdict."
                            ),
                            location=table.qualified_name,
                        )
                    )
                continue
            # A restrictive bucket_id floor confines the whole table to a
            # bucket regardless of the permissive policies — not cross-bucket.
            floored = any(
                (not p.permissive) and _policy_scopes_bucket(p, table)
                for p in table.policies
            )
            for policy in table.policies:
                if not policy.permissive:
                    continue
                # Check the clause that gates which bucket's rows this command
                # reaches: USING for read/affect (SELECT/UPDATE/DELETE/ALL),
                # WITH CHECK for INSERT. (A policy that scopes bucket only in
                # the *other* clause still leaks on its row-reach side.)
                clause = _command_clause(policy)
                if clause is None:
                    continue  # nothing to analyze
                if is_literal_true(clause):
                    continue  # SEC008 / SEC028 territory
                pid = f"{table.qualified_name}.{policy.name}"
                if pid in allowlist:
                    continue
                if _references_bucket_id(clause, table):
                    # The row-reach clause scopes the bucket; does the check on
                    # the new row?
                    escape = _write_escape(policy, table)
                    if escape is not None:
                        out.append(self._write_violation(table, policy, pid, escape))
                elif not floored:
                    out.append(self._violation(table, policy, pid))
        return out

    def _write_violation(
        self, table: Table, policy: Policy, pid: str, escape: str
    ) -> Violation:
        return Violation(
            rule_id=self.id,
            severity=self.severity,
            title=self.title,
            message=(
                f"Policy {policy.name!r} on {table.qualified_name} "
                f"({policy.command}) names the bucket in USING but not in WITH "
                "CHECK, which replaces USING for the new row, so a caller can "
                f"{escape}. Repeat the `{_BUCKET_COLUMN}` condition in WITH "
                f"CHECK, or allowlist {pid!r} in [lint.rules.SEC050] if "
                "cross-bucket writes are intended."
            ),
            location=pid,
        )

    def _violation(
        self, table: Table, policy: Policy, pid: str
    ) -> Violation:
        return Violation(
            rule_id=self.id,
            severity=self.severity,
            title=self.title,
            message=(
                f"Policy {policy.name!r} on {table.qualified_name} "
                f"({policy.command}) authorizes object access but its predicate "
                f"references no {_BUCKET_COLUMN} condition, so it applies to "
                "every bucket — a caller authorized for one bucket can reach "
                "objects in another. Scope the policy with a "
                f"`{_BUCKET_COLUMN} = '<bucket>'` predicate, or allowlist "
                f"{pid!r} in [lint.rules.SEC050] if cross-bucket access is "
                "intended."
            ),
            location=pid,
        )
