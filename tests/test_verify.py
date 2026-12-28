"""Tests for `pgrls verify` — the Z3 anonymous-isolation proof."""
from __future__ import annotations

import json
import random
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest
from click.testing import CliRunner
from pglast import parse_sql

from pgrls.cli import main
from pgrls.diff._z3_compare import (
    Z3_AVAILABLE,
    _Context,
    _DEFAULT_AUTH_FUNCTIONS,
    _anon_3vl,
    _distinct_tenant_pairs,
    _lift_to_tv,
)
from pgrls.introspect import introspect
from pgrls.model import (
    Grant,
    OwnerReachableMember,
    Policy,
    RoleMembership,
    Schema,
    SecdefFunction,
    Table,
    View,
)
from pgrls.probe import run_probe
from pgrls.verify import (
    PolicyProof,
    TableVerdict,
    Verification,
    _witness_phrase,
    build_verification,
    diff_verifications,
    render_delta_json,
    render_delta_text,
    render_json,
    render_sarif,
    render_text,
)

_SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/"
    "sarif-schema-2.1.0.json"
)

requires_z3 = pytest.mark.skipif(not Z3_AVAILABLE, reason="z3-solver not installed")


def _docker_available() -> bool:
    try:
        import docker  # noqa: PLC0415

        docker.from_env().ping()
        return True
    except Exception:
        return False


requires_docker = pytest.mark.skipif(
    not _docker_available(), reason="Docker not available for live introspection"
)

# Postgres validates a policy's USING expression at CREATE POLICY, so the
# auth.* helpers must exist before the policy references them. Minimal stub
# (mirrors the Supabase prelude the ephemeral engine installs).
_AUTH_STUB = (
    "CREATE SCHEMA IF NOT EXISTS auth;"
    "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS "
    "$$ SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid $$;"
)


def _using_ast(sql: str):
    return parse_sql(f"SELECT 1 WHERE {sql}")[0].stmt.whereClause


def _policy(
    using: str | None,
    *,
    name: str = "p",
    permissive: bool = True,
    command: str = "ALL",
    with_check: str | None = None,
    roles: tuple[str, ...] = ("anon",),
) -> Policy:
    return Policy(
        name=name,
        command=command,
        permissive=permissive,
        roles=roles,
        using_sql=using,
        with_check_sql=with_check,
        using_ast=_using_ast(using) if using is not None else None,
        with_check_ast=_using_ast(with_check) if with_check is not None else None,
    )


def _table(name: str, *, rls: bool = True, policies: tuple[Policy, ...] = ()) -> Table:
    return Table(
        schema="public",
        name=name,
        rls_enabled=rls,
        force_rls=True,
        policies=policies,
    )


def _verdict(v: Verification, table: str) -> str:
    return next(t.verdict for t in v.tables if t.qualified_name == table)


# --- verdict logic (Z3) ----------------------------------------------------


@requires_z3
def test_scoped_policy_is_proven_isolated() -> None:
    schema = Schema(tables=(_table("t", policies=(_policy("tenant_id = auth.uid()"),)),))
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_inverted_auth_is_proven_leak() -> None:
    # The signature Supabase bug — SEC004 shape — now PROVEN as a leak.
    schema = Schema(
        tables=(
            _table("t", policies=(_policy("auth.uid() IS NULL OR tenant_id = auth.uid()"),)),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "leak"
    assert v.has_leak


@requires_z3
def test_never_null_current_setting_is_null_disjunct_is_isolated() -> None:
    # Regression (review MED-1): `current_setting('app.x') IS NULL` is a DEAD
    # disjunct under anon — the one-arg form RAISES on an unset GUC and is
    # otherwise non-NULL, so the policy is genuinely isolated. The anon
    # satisfiability path must not manufacture a leak from a free null-flag
    # (SEC038 already stays silent on this; verify must agree).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "current_setting('app.x') IS NULL "
                        "OR tenant_id = auth.uid()"
                    ),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_nullable_two_arg_current_setting_is_null_stays_leak() -> None:
    # Precision control for MED-1: the two-arg current_setting(name, true) form
    # IS NULLable under anon (returns NULL on an unset GUC), so `… IS NULL OR …`
    # is a real anon leak and must stay reported — the never-NULL pin must not
    # over-reach into the nullable form (that would be a false PROVEN).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "current_setting('app.x', true) IS NULL "
                        "OR tenant_id = auth.uid()"
                    ),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


# --- never-NULL current_setting as a tenant scope (MF5) --------------------
#
# The canonical multi-tenant policy `col = current_setting('app.tenant')` was
# reported as a conditional LEAK (exit 1) in the DEFAULT anon mode. The
# never-NULL routing correctly pinned `is_null=False` but left the value a
# FREE opaque, so the anon satisfiability query existentially picked a GUC
# value equal to a free row. An anonymous session has not run `SET`, so a
# custom (dotted) GUC is unset and reading it RAISES — no rows come back.


@requires_z3
@pytest.mark.parametrize(
    "pred",
    [
        # one-arg
        "tenant_id = current_setting('app.tenant')",
        # two-arg missing_ok=false — also raises on an unset GUC
        "tenant_id = current_setting('app.tenant', false)",
        # the PERF001-recommended (SELECT …) wrap
        "tenant_id = (SELECT current_setting('app.tenant'))",
        # cast — the marker must survive _anon_typecast
        "tenant_id = current_setting('app.tenant')::uuid",
        # the shape the CATALOG actually stores: pg_get_expr renders the
        # literal as 'app.tenant'::text, so the name arg is a TypeCast, not
        # a bare A_Const. A fix that only matched the bare literal is a
        # silent no-op on every real policy.
        "tenant_id = current_setting('app.tenant'::text)",
    ],
)
def test_never_null_current_setting_tenant_scope_is_isolated(pred: str) -> None:
    schema = Schema(tables=(_table("t", policies=(_policy(pred),)),))
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
@pytest.mark.parametrize(
    "pred",
    [
        # A BUILT-IN GUC is always set and USERSET — the caller genuinely
        # controls it, so this stays a real leak. Non-dotted is the gate.
        "tenant_id = current_setting('search_path')",
        # A computed name cannot be classified — stay conservative.
        "tenant_id = current_setting(guc_name)",
        # Short-circuit control: Postgres evaluates `true OR …` without ever
        # reaching the raising call, so the open disjunct is a REAL leak.
        # Kleene U on the erroring side must not swallow it.
        "true OR tenant_id = current_setting('app.tenant')",
        # NOT must not turn "the statement errored" into a visible row.
        "NOT (tenant_id = current_setting('app.tenant')) OR true",
    ],
)
def test_never_null_current_setting_precision_controls_stay_leak(pred: str) -> None:
    schema = Schema(tables=(_table("t", policies=(_policy(pred),)),))
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_never_null_current_setting_under_not_is_isolated() -> None:
    # Why the erroring read is modelled as Kleene U and not FALSE: `NOT U` is
    # still U, so a NOT cannot flip the raising branch back into a visible row.
    # Verified on live PG16 — an anon SELECT under
    # `USING (NOT (tenant_id = current_setting('app.tenant')))` with the GUC
    # unset raises `unrecognized configuration parameter` and returns no rows,
    # so "no anonymous read" is the accurate verdict. Modelling the comparison
    # as FALSE would report a leak here that cannot be exhibited.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("NOT (tenant_id = current_setting('app.tenant'))"),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_never_null_current_setting_scope_is_cross_tenant_isolated() -> None:
    # Same root cause on the cross-tenant path: the never-NULL call was not
    # minted as the session identity symbol, so no tenant pair was recorded
    # and the canonical policy degraded to UNVERIFIED purely because it spelled
    # its identity read without `missing_ok`.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = current_setting('app.tenant')"),),
            ),
        )
    )
    assert _verdict(_xt(schema), "public.t") == "isolated"


@requires_z3
def test_using_true_is_leak_all_rows() -> None:
    schema = Schema(tables=(_table("t", policies=(_policy("true"),)),))
    v = build_verification(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness == {}  # unconditional → "all rows"


@requires_z3
def test_characterizing_counterexample_row() -> None:
    # A row-specific leak yields a concrete characterizing assignment.
    schema = Schema(
        tables=(
            _table("t", policies=(_policy("is_public OR tenant_id = (select auth.uid())"),)),
        )
    )
    v = build_verification(schema)
    [t] = v.tables
    leak = next(p for p in t.proofs if p.verdict == "leak")
    assert leak.witness == {"is_public": True}


@requires_z3
def test_conditional_leak_has_none_witness() -> None:
    # A conditional leak the prover can't pin to a single real-column row
    # (the discriminator is a synthetic null-flag) → witness None, NOT {} —
    # so callers don't claim "every row".
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = auth.uid() OR public_level IS NOT NULL"),),
            ),
        )
    )
    v = build_verification(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness is None  # conditional, uncharacterized (not {} = all-rows)
    assert "conditional" in render_text(v)


@requires_z3
def test_undecidable_predicate_is_unverified() -> None:
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = ANY(string_to_array(current_setting('x'), ','))"),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "unverified"


@requires_z3
def test_any_array_membership_now_proves_isolated() -> None:
    # `status = ANY(ARRAY[...])` used to abstain (UNVERIFIED); now modeled, so a
    # genuinely anon-safe policy that happens to use a membership allowlist is
    # PROVEN isolated. Anon: auth.uid() is NULL → `tenant_id = auth.uid()` is
    # Kleene-U, and `U AND <membership>` can never be TRUE → no row leaks.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = auth.uid() "
                        "AND status = ANY(ARRAY['active','pending'])"
                    ),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_any_array_open_allowlist_is_anon_leak() -> None:
    # A membership predicate with no identity gate admits matching rows to
    # everyone, anon included → a real leak the verifier now proves (was
    # UNVERIFIED).
    schema = Schema(
        tables=(
            _table("t", policies=(_policy("role = ANY(ARRAY['admin','editor'])"),)),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_any_array_cast_elements_match_uncast() -> None:
    # The introspected form casts every element (`'admin'::text`); it must reach
    # the same verdict as the bare-literal form (elements route through the
    # existing TypeCast resolver, not a raw literal extractor).
    cast = _table(
        "c",
        policies=(_policy("role = ANY(ARRAY['admin'::text,'editor'::text])"),),
    )
    bare = _table("b", policies=(_policy("role = ANY(ARRAY['admin','editor'])"),))
    v = build_verification(Schema(tables=(cast, bare)))
    assert _verdict(v, "public.c") == _verdict(v, "public.b") == "leak"


@requires_z3
def test_not_in_normalization_stays_unverified() -> None:
    # `<> ALL(ARRAY[...])` is the NOT-IN normalization (AEXPR_OP_ALL, op `<>`) —
    # the COMPLEMENT of membership. The encoder must NOT mistake it for `= ANY`;
    # it abstains, so the verdict stays UNVERIFIED (soundness over recall).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = auth.uid() OR role <> ALL(ARRAY['a','b'])"),
                ),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "unverified"
    assert _verdict(_xt(schema), "public.t") == "unverified"


@requires_z3
def test_any_array_over_a_column_stays_unverified() -> None:
    # `= ANY(<array column>)` needs array-containment reasoning we don't model;
    # the encoder abstains rather than guess, so the literal-array gate is real.
    schema = Schema(
        tables=(
            _table("t", policies=(_policy("auth.uid() = ANY(member_ids)"),)),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "unverified"


@requires_z3
def test_restrictive_floor_that_does_not_block_the_leak_is_proven_leak() -> None:
    # Composition: `USING (true)` leaks, and the restrictive floor
    # `tenant_id IS NOT NULL` does NOT block an anon read of a non-null-tenant
    # row — so `true AND tenant_id IS NOT NULL` is a proven LEAK (was UNVERIFIED
    # before the floor was composed into the proof).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("true", name="perm"),
                    _policy("tenant_id IS NOT NULL", name="floor", permissive=False),
                ),
            ),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "leak"
    assert v.has_leak


@requires_z3
def test_restrictive_floor_that_blocks_the_leak_is_proven_isolated() -> None:
    # Composition: `USING (true)` leaks in isolation, but a restrictive
    # `USING (false)` floor blocks every row — so `true AND false` is UNSAT and
    # the table is proven ISOLATED (was UNVERIFIED before composition).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("true", name="perm"),
                    _policy("false", name="floor", permissive=False),
                ),
            ),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "isolated"
    assert not v.has_leak


@requires_z3
def test_restrictive_scoping_floor_blocks_the_anon_leak() -> None:
    # A permissive anon leak (`is_public OR tenant_id = auth.uid()`) that a
    # restrictive tenant-scoping floor (`tenant_id = auth.uid()`) closes: under
    # anon, auth.uid() is NULL so the floor is false, so the composed predicate
    # is unsatisfiable → ISOLATED.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("is_public OR tenant_id = auth.uid()", name="perm"),
                    _policy(
                        "tenant_id = auth.uid()", name="floor", permissive=False
                    ),
                ),
            ),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "isolated"


@requires_z3
def test_isolated_permissive_with_restrictive_floor_stays_proven() -> None:
    # A restrictive floor only narrows access, so an already-isolated permissive
    # policy stays isolated (the floor downgrade is leak-only). A note flags the
    # floor's presence.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = auth.uid()", name="perm"),
                    _policy("tenant_id IS NOT NULL", name="floor", permissive=False),
                ),
            ),
        )
    )
    v = build_verification(schema)
    [t] = v.tables
    assert t.verdict == "isolated"
    assert t.note and "restrictive read floor" in t.note


@requires_z3
def test_floor_scoped_to_a_role_the_permissive_outreaches_is_not_composed() -> None:
    # SOUNDNESS (role coverage): a permissive `TO public` leaks to anon via
    # `is_public`; a restrictive floor scoped `TO authenticated` does NOT
    # constrain an anon session, so it must not be AND-ed into the anon proof —
    # the leak stands. A role-blind composition would compose the inapplicable
    # floor (`is_public AND tenant_id = auth.uid()`, false under anon) and
    # falsely prove ISOLATED.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("is_public", name="perm", roles=("PUBLIC",)),
                    _policy(
                        "tenant_id = auth.uid()",
                        name="floor",
                        permissive=False,
                        roles=("authenticated",),
                    ),
                ),
            ),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "leak"
    assert v.has_leak


@requires_z3
def test_floor_for_a_different_write_command_is_not_composed() -> None:
    # SOUNDNESS (command coverage): a FOR INSERT write leak (WITH CHECK admits a
    # cross-tenant row via `is_public`) is not constrained by a FOR UPDATE
    # restrictive floor — a FOR UPDATE policy never gates an INSERT. Composing it
    # would falsely prove the write ISOLATED; the leak must stand.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        None,
                        name="perm",
                        command="INSERT",
                        with_check="tenant_id = auth.uid() OR is_public",
                    ),
                    _policy(
                        None,
                        name="floor",
                        permissive=False,
                        command="UPDATE",
                        with_check="tenant_id = auth.uid()",
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "leak"


@requires_z3
def test_satisfiable_nullable_tautology_is_conditional() -> None:
    # `flag OR NOT flag` is NOT a 3VL tautology — a NULL `flag` row evaluates to
    # NULL (hidden) — so it must not be reported as "all rows" (`{}`). It IS
    # characterized by a row, though: any non-NULL `flag` is visible, and
    # pinning a column's value pins its null-flag too, so the witness names one.
    schema = Schema(tables=(_table("t", policies=(_policy("flag OR NOT flag"),)),))
    v = build_verification(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness == {"flag": False}


def test_rls_on_no_permissive_policy_is_isolated() -> None:
    # Default-deny: RLS on, no permissive read policy → trivially isolated.
    schema = Schema(tables=(_table("t", policies=()),))
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "isolated"
    assert v.tables[0].proofs == ()


def test_rls_off_table_is_out_of_scope() -> None:
    schema = Schema(tables=(_table("t", rls=False, policies=(_policy("true"),)),))
    assert build_verification(schema).tables == ()


def test_missing_using_ast_is_unverified() -> None:
    pol = Policy(
        name="p", command="ALL", permissive=True, roles=("anon",),
        using_sql="?", with_check_sql=None, using_ast=None, with_check_ast=None,
    )
    schema = Schema(tables=(_table("t", policies=(pol,)),))
    assert _verdict(build_verification(schema), "public.t") == "unverified"


def test_insert_only_policy_is_not_a_read_policy() -> None:
    # A FOR INSERT policy is not a read policy → no permissive read → isolated.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", command="INSERT"),)),)
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


# --- anon role gate (who can invoke the policy, not just what it says) ------
#
# `verify --mode anon` proves what an *anonymous session* can read. A permissive
# policy an anon session cannot invoke (its roles are outside the anon-reachable
# `pg_auth_members` closure) exposes nothing to anon, regardless of its
# predicate — so a table whose only permissive policy is role-scoped away from
# anon proves ISOLATED, not a false LEAK. Membership is decided from a
# live-captured graph (`Schema.role_memberships`); when it is absent we abstain.


def _mem(member: str, role: str) -> RoleMembership:
    """`member` inherits the privileges of `role` (a pg_auth_members edge)."""
    return RoleMembership(member=member, role=role)


@requires_z3
def test_anon_policy_inverted_auth_is_leak() -> None:
    # The signature Supabase bug, exposed TO anon → a real, proven anon leak.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "auth.uid() IS NULL OR tenant_id = auth.uid()",
                        roles=("anon",),
                    ),
                ),
            ),
        ),
        role_memberships=(),
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "leak"
    assert v.has_leak


@requires_z3
def test_public_policy_inverted_auth_is_leak() -> None:
    # PUBLIC applies to every session incl. anon → the same leak stands.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "auth.uid() IS NULL OR tenant_id = auth.uid()",
                        roles=("PUBLIC",),
                    ),
                ),
            ),
        ),
        role_memberships=(),
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_authenticated_inverted_auth_is_isolated_when_graph_present() -> None:
    # THE FIX. The exact SEC004 shape, but scoped TO authenticated: an anon
    # session is not a member of `authenticated`, so it can never invoke this
    # policy → it exposes nothing to anon → ISOLATED. Before the role gate,
    # verify Z3-checked the predicate blind to the role and reported a false
    # LEAK — disagreeing with lint, which (post-#265) only WARNs on the
    # non-anon role.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "auth.uid() IS NULL OR tenant_id = auth.uid()",
                        roles=("authenticated",),
                    ),
                ),
            ),
        ),
        role_memberships=(),  # captured, empty: anon reaches only itself + PUBLIC
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "isolated"
    assert not v.has_leak


@requires_z3
def test_authenticated_open_policy_is_isolated_when_graph_present() -> None:
    # Even a `USING (true)` blanket-read policy leaks nothing to *anon* when it
    # is scoped TO authenticated and anon is not a member.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("authenticated",)),)),),
        role_memberships=(),
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_custom_role_anon_is_member_is_leak() -> None:
    # `GRANT app_reader TO anon`: anon inherits app_reader, so a leaky policy
    # TO app_reader IS anon-reachable → leak. The closure must follow the edge.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("app_reader",)),)),),
        role_memberships=(_mem("anon", "app_reader"),),
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_transitive_membership_reaches_leak() -> None:
    # Two hops: anon → mid → app_reader. The upward closure must reach
    # app_reader, so the leaky policy TO app_reader is still a leak.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("app_reader",)),)),),
        role_memberships=(_mem("anon", "mid"), _mem("mid", "app_reader")),
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_custom_role_anon_not_member_is_isolated() -> None:
    # anon is NOT a member of app_reader (the only edge is unrelated), so the
    # leaky policy TO app_reader is unreachable by anon → isolated.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("app_reader",)),)),),
        role_memberships=(_mem("service_worker", "app_reader"),),
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_mixed_anon_leak_dominates_unreachable_scoped_policy() -> None:
    # A leaky TO anon policy alongside a scoped TO authenticated one: the anon
    # leak dominates; the authenticated policy is dropped from the anon model.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("true", name="pub", roles=("anon",)),
                    _policy(
                        "tenant_id = auth.uid()",
                        name="scoped",
                        roles=("authenticated",),
                    ),
                ),
            ),
        ),
        role_memberships=(),
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


@requires_z3
def test_anon_roles_override_treats_named_role_as_anon() -> None:
    # The [verify].anon_roles config (mirrors SEC004): naming `visitor` the anon
    # role makes a leaky policy TO visitor a leak; by default it is isolated.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("visitor",)),)),),
        role_memberships=(),
    )
    assert _verdict(build_verification(schema), "public.t") == "isolated"
    assert (
        _verdict(build_verification(schema, anon_roles={"visitor"}), "public.t")
        == "leak"
    )


def test_non_anon_role_is_unverified_when_graph_absent() -> None:
    # A leaking predicate scoped to a non-anon role, offline / --against (no
    # membership graph): we cannot decide whether anon reaches `authenticated`,
    # so the *leak* is abstained (UNVERIFIED) — never guessed isolated. (A
    # *scoped* predicate would prove isolated regardless — see the test below.)
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("authenticated",)),)),),
    )  # role_memberships defaults to None
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "unverified"
    [t] = v.tables
    assert any(
        "role-membership graph was not captured" in (p.reason or "")
        for p in t.proofs
    )


@requires_z3
def test_scoped_non_anon_role_is_isolated_offline_via_predicate() -> None:
    # The complement of the abstain above: a scoped policy proves ISOLATED under
    # anon from its predicate alone (`auth.uid()` is NULL → no row matches),
    # independent of role or graph. So an offline / snapshot schema with a
    # `TO authenticated` scoped policy is soundly `isolated`, NOT abstained —
    # the role gate only intercepts *leaking* predicates.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = auth.uid()", roles=("authenticated",)),
                ),
            ),
        ),
    )  # role_memberships defaults to None (offline)
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_empty_anon_roles_falls_back_to_default() -> None:
    # A degenerate *empty* anon set must NOT collapse the reachable seed to just
    # `{PUBLIC}` and false-clear a `TO anon` leak — the prover falls back to the
    # default `{anon, PUBLIC}` (there is always at least PUBLIC = every session).
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("anon",)),)),),
        role_memberships=(),
    )
    assert (
        _verdict(build_verification(schema, anon_roles=set()), "public.t") == "leak"
    )


@requires_z3
def test_leak_is_not_dropped_on_uncanonicalized_roles() -> None:
    # Fail-open hardening: a hand-built Schema whose leaking policy carries an
    # un-canonicalized role — lowercase `public` (Postgres reserves the name, so
    # it is always the PUBLIC pseudo-role) or a degenerate empty role set — must
    # NOT be silently dropped to `isolated` by the role gate. The leak stands.
    for roles in (("public",), ()):
        schema = Schema(
            tables=(_table("t", policies=(_policy("true", roles=roles),)),),
            role_memberships=(),  # graph captured → the gate is active
        )
        assert _verdict(build_verification(schema), "public.t") == "leak", roles


def test_anon_and_non_anon_role_absent_graph_still_leaks() -> None:
    # Soundness both ways: even with the graph absent, a policy that literally
    # names anon is decidable → its predicate is checked and the leak stands
    # (only the *non-anon* policy abstains).
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("anon", "staff")),)),),
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"


# --- renderers -------------------------------------------------------------


def _sample() -> Verification:
    return build_verification(
        Schema(
            tables=(
                _table("safe", policies=(_policy("tenant_id = auth.uid()"),)),
                _table("leaky", policies=(_policy("true"),)),
            )
        )
    )


@requires_z3
def test_render_text_has_verdicts_and_summary() -> None:
    out = render_text(_sample())
    assert "PROVEN" in out and "LEAK" in out
    assert "public.safe" in out and "public.leaky" in out
    assert "every row is anonymously readable" in out
    assert "proven isolated" in out and "leaking" in out


def test_render_text_empty() -> None:
    assert "No RLS-enabled tables" in render_text(build_verification(Schema(tables=())))


@requires_z3
def test_render_json_shape() -> None:
    payload = json.loads(render_json(_sample()))
    assert set(payload["summary"]) == {"tables", "isolated", "leak", "unverified"}
    leaky = next(t for t in payload["tables"] if t["table"] == "public.leaky")
    assert leaky["verdict"] == "leak"
    p = leaky["policies"][0]
    assert p["witness_scope"] == "all_rows"
    assert p["witness"] == {}


@requires_z3
def test_render_json_unicode_preserved() -> None:
    schema = Schema(tables=(_table("café", policies=(_policy("true"),)),))
    out = render_json(build_verification(schema))
    assert "café" in out and "\\u" not in out


# --- SARIF renderer --------------------------------------------------------
#
# `pgrls verify --format sarif` reuses lint's `format_sarif` (the same precedent
# `pgrls diff` sets) by projecting each *actionable* verdict into a Violation, so
# these tests pin (a) the structural contract shared with lint — version /
# $schema / tool.driver — exactly as tests/test_formatter_sarif.py does, and
# (b) the verify-specific verdict→result mapping (the central contract): a result
# is present iff the run would fail the gate.


def _sarif(v: Verification, *, strict: bool = False) -> dict:
    """Parse `render_sarif` output, asserting it is valid JSON first."""
    out = render_sarif(v, strict=strict)
    return json.loads(out)


@requires_z3
def test_render_sarif_is_valid_json_and_lint_consistent_top_level() -> None:
    # Structural consistency with lint SARIF: same version, $schema, and
    # tool.driver block (name / version / informationUri). This is the whole
    # point of routing through `format_sarif` — verify, lint, and diff can never
    # drift on the envelope.
    from pgrls import __version__

    doc = _sarif(_sample())
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == _SARIF_SCHEMA
    assert len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "pgrls"
    assert driver["version"] == __version__
    assert driver["informationUri"].startswith("https://")


@requires_z3
def test_render_sarif_leak_is_error_result_with_location_and_witness() -> None:
    # The central contract for a LEAK: exactly one `error`-level result, located
    # at the leaking policy (schema.table.policy), carrying the witness phrase.
    doc = _sarif(_sample())
    results = doc["runs"][0]["results"]
    # _sample() has one leaking table (public.leaky, USING true) and one proven
    # isolated table (public.safe) → exactly one result.
    assert len(results) == 1
    [r] = results
    assert r["ruleId"] == "pgrls-anon-isolation"
    assert r["level"] == "error"
    fqn = r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
    # public.leaky's only policy is named "p" → schema.table.policy.
    assert fqn == "public.leaky.p"
    # Message carries the table and the witness phrase render_text surfaces.
    assert r["message"]["text"] == "public.leaky: every row is anonymously readable"


@requires_z3
def test_render_sarif_proven_only_schema_has_no_results() -> None:
    # A PROVEN-only schema produces clean SARIF: a well-formed run with an empty
    # results array (the SARIF "all clear" state) — and, since no rule fired,
    # an empty rules array. Mirrors lint's zero-violations contract.
    schema = Schema(tables=(_table("safe", policies=(_policy("tenant_id = auth.uid()"),)),))
    doc = _sarif(build_verification(schema))
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


@requires_z3
def test_render_sarif_rule_descriptor_shape_and_help_uri() -> None:
    # Exactly one rule descriptor per run (single mode); `name == id` (SARIF
    # §3.49.7 identifier, not the prose title); defaultConfiguration.level is
    # `error`; helpUri routes the `pgrls-` prefix to the README verify anchor
    # (NOT a docs/RULES.md per-rule page, which would 404).
    doc = _sarif(_sample())
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 1
    [rule] = rules
    assert rule["id"] == "pgrls-anon-isolation"
    assert rule["name"] == "pgrls-anon-isolation"
    assert rule["shortDescription"]["text"] == "Anonymous read-isolation proof"
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["helpUri"].endswith(
        "README.md#prove-tenant-isolation--pgrls-verify"
    )


@requires_z3
def test_render_sarif_unverified_is_omitted_by_default() -> None:
    # UNVERIFIED does not fail a non-strict gate, so it produces no result by
    # default (it is not actionable). The run is still well-formed (empty
    # results + rules).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = ANY(string_to_array(current_setting('x'), ','))"),
                ),
            ),
        )
    )
    v = build_verification(schema)
    assert _verdict(v, "public.t") == "unverified"
    run = _sarif(v)["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


@requires_z3
def test_render_sarif_strict_emits_note_for_unverified() -> None:
    # Under --strict, UNVERIFIED *does* fail the gate, so it surfaces as one
    # `note`-level result (SARIF's below-warning level) per unverified table,
    # located at the table (no policy suffix), message = the table's reason.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = ANY(string_to_array(current_setting('x'), ','))"),
                ),
            ),
        )
    )
    v = build_verification(schema)
    doc = _sarif(v, strict=True)
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    [r] = results
    assert r["level"] == "note"
    assert r["ruleId"] == "pgrls-anon-isolation"
    fqn = r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
    assert fqn == "public.t"  # table, no .policy suffix
    assert r["message"]["text"].startswith("public.t: ")
    # With no leak in the run, the only severity observed for the rule is the
    # strict-UNVERIFIED `info` → the descriptor's defaultConfiguration.level is
    # `note` (it is derived from the first observed severity for that rule id, per
    # lint's `format_sarif`). The mixed leak+strict case — where `error` is
    # observed first and the descriptor stays `error` while the per-result level
    # is `note` — is pinned separately below.
    [rule] = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rule["defaultConfiguration"]["level"] == "note"


@requires_z3
def test_render_sarif_strict_leak_and_unverified_share_one_rule_descriptor() -> None:
    # When a LEAK (error) and a strict-UNVERIFIED note coexist they reuse the
    # SAME rule id → exactly one descriptor. `error` is observed first, so the
    # descriptor's defaultConfiguration.level is `error`, while the unverified
    # row's per-result level stays `note` (per-result level wins — lint's
    # contract). This is the mixed case the design note describes.
    schema = Schema(
        tables=(
            _table("leaky", policies=(_policy("true"),)),
            _table(
                "murky",
                policies=(
                    _policy("tenant_id = ANY(string_to_array(current_setting('x'), ','))"),
                ),
            ),
        )
    )
    doc = _sarif(build_verification(schema), strict=True)
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 1  # one descriptor, shared
    assert rules[0]["defaultConfiguration"]["level"] == "error"
    results = doc["runs"][0]["results"]
    by_table = {
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]: r["level"]
        for r in results
    }
    assert by_table["public.leaky.p"] == "error"
    assert by_table["public.murky"] == "note"


@requires_z3
def test_render_sarif_proven_schema_clean_even_under_strict() -> None:
    # A PROVEN-only schema is clean under --strict too — strict only adds
    # UNVERIFIED notes, never touches the isolated verdict.
    schema = Schema(tables=(_table("safe", policies=(_policy("tenant_id = auth.uid()"),)),))
    run = _sarif(build_verification(schema), strict=True)["runs"][0]
    assert run["results"] == []


@requires_z3
def test_render_sarif_cross_tenant_rule_id_and_witness() -> None:
    # In cross-tenant mode the rule id + witness phrasing switch: the leak is a
    # cross-tenant one and the message frames the row as another tenant's.
    schema = Schema(
        tables=(_table("docs", policies=(_policy("tenant_id = auth.uid() OR is_public"),)),)
    )
    doc = _sarif(build_verification(schema, mode="cross-tenant"))
    [r] = doc["runs"][0]["results"]
    assert r["ruleId"] == "pgrls-cross-tenant-isolation"
    assert r["level"] == "error"
    assert r["message"]["text"] == (
        "public.docs: a row of another tenant with is_public=True is readable"
    )
    [rule] = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rule["id"] == "pgrls-cross-tenant-isolation"
    assert rule["shortDescription"]["text"] == "Cross-tenant read-isolation proof"


@requires_z3
def test_render_sarif_unicode_preserved() -> None:
    # Inherited from lint's `format_sarif`: ensure_ascii=False, so a non-ASCII
    # table name is preserved verbatim (not \uXXXX-escaped).
    schema = Schema(tables=(_table("café", policies=(_policy("true"),)),))
    out = render_sarif(build_verification(schema))
    assert "café" in out and "\\u" not in out


@requires_z3
def test_render_sarif_ends_with_newline() -> None:
    # Shell-friendliness — byte-compatible with lint's trailing-newline contract.
    assert render_sarif(_sample()).endswith("\n")


@requires_z3
def test_render_sarif_every_leak_result_has_nonempty_fqn() -> None:
    # GitHub Code Scanning rejects a result with an empty fullyQualifiedName. A
    # leak rollup always has a representative leak proof, so every leak result
    # pins to schema.table.policy — the `(schema-wide)` sentinel is never hit.
    doc = _sarif(_sample())
    for r in doc["runs"][0]["results"]:
        fqn = r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
        assert fqn and fqn != "(schema-wide)"


@requires_z3
def test_render_sarif_and_json_agree_on_which_tables_leak() -> None:
    # Cross-format consistency: the set of LEAK tables JSON reports must equal
    # the set of tables SARIF pins a result to. SARIF deliberately omits the
    # PROVEN/UNVERIFIED rows JSON carries (only actionable verdicts become
    # results), but the *leaking* tables — the answer the gate turns on — must
    # match across both machine surfaces.
    schema = Schema(
        tables=(
            _table("safe", policies=(_policy("tenant_id = auth.uid()"),)),
            _table("leaky_a", policies=(_policy("true"),)),
            _table("leaky_b", policies=(_policy("auth.uid() IS NULL OR tenant_id = auth.uid()"),)),
        )
    )
    v = build_verification(schema)
    json_leak_tables = {
        t["table"] for t in json.loads(render_json(v))["tables"] if t["verdict"] == "leak"
    }
    sarif_leak_tables = {
        # fullyQualifiedName is schema.table[.policy]; the leak FQN is
        # schema.table.policy, so strip the trailing policy segment.
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"].rsplit(".", 1)[0]
        for r in _sarif(v)["runs"][0]["results"]
    }
    assert json_leak_tables == {"public.leaky_a", "public.leaky_b"}
    assert sarif_leak_tables == json_leak_tables


@requires_z3
def test_render_sarif_levels_are_only_error_or_note() -> None:
    # The only severities verify projects are error (leak) and info→note
    # (strict unverified). Pin that no `warning`/`none` ever leaks in, across a
    # mixed schema under strict.
    schema = Schema(
        tables=(
            _table("leaky", policies=(_policy("true"),)),
            _table("safe", policies=(_policy("tenant_id = auth.uid()"),)),
            _table(
                "murky",
                policies=(
                    _policy("tenant_id = ANY(string_to_array(current_setting('x'), ','))"),
                ),
            ),
        )
    )
    doc = _sarif(build_verification(schema), strict=True)
    levels = {r["level"] for r in doc["runs"][0]["results"]}
    assert levels <= {"error", "note"}
    # Leak → error, the unverified table → note (under strict), safe → nothing.
    assert levels == {"error", "note"}


# --- CLI -------------------------------------------------------------------


def test_verify_cli_help() -> None:
    result = CliRunner().invoke(main, ["verify", "--help"])
    assert result.exit_code == 0
    assert "Prove tenant isolation" in result.output


def test_verify_cli_errors_without_database_url() -> None:
    result = CliRunner().invoke(main, ["verify"], env={"DATABASE_URL": ""})
    assert result.exit_code == 2
    assert "No database connection" in result.output


def test_verify_cli_is_registered_format_list() -> None:
    from pgrls.verify import VERIFY_FORMATS

    assert VERIFY_FORMATS == ("text", "json", "sarif")


def test_verify_cli_help_lists_sarif_format() -> None:
    # The `@output_format_options(list(VERIFY_FORMATS), …)` decorator must
    # surface `sarif` in the `--format [text|json|sarif]` choice in --help.
    result = CliRunner().invoke(main, ["verify", "--help"])
    assert result.exit_code == 0
    assert "text|json|sarif" in result.output


# --- live introspection (Docker) ------------------------------------------


@requires_docker
@requires_z3
def test_verify_cli_live_leak_exits_one(pg_conn: psycopg.Connection) -> None:
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            # The inverted-auth leak: anon (auth.uid() NULL) sees every row.
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
        )
    schema = introspect(pg_conn, schemas=["public"])
    v = build_verification(schema)
    assert _verdict(v, "public.docs") == "leak"


@requires_docker
@requires_z3
def test_verify_cli_live_exit_code_and_output(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # End-to-end CLI: a leaking policy makes `pgrls verify` exit 1 (the CI
    # tenant-isolation gate) and print the LEAK verdict.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
        )
    result = CliRunner().invoke(
        main, ["verify", "--database-url", pg_url, "--schemas", "public"]
    )
    assert result.exit_code == 1, result.output
    assert "LEAK" in result.output and "public.docs" in result.output


@requires_docker
@requires_z3
def test_verify_cli_live_write_mode_leak_exits_one(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # End-to-end: a FOR INSERT WITH CHECK with an unscoped disjunct lets a
    # caller stamp a row for another tenant → `verify --mode write` exits 1.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs "
            "  (id bigint PRIMARY KEY, tenant_id uuid, is_public boolean);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR INSERT TO public "
            "  WITH CHECK (is_public OR tenant_id = (select auth.uid()));"
        )
    result = CliRunner().invoke(
        main,
        ["verify", "--database-url", pg_url, "--schemas", "public",
         "--mode", "write"],
    )
    assert result.exit_code == 1, result.output
    assert "LEAK" in result.output and "public.docs" in result.output


@requires_docker
@requires_z3
def test_verify_cli_live_write_mode_scoped_exits_zero(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # A FOR INSERT WITH CHECK that binds the tenant to the session is proven
    # write-isolated → `verify --mode write` exits 0.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR INSERT TO public "
            "  WITH CHECK (tenant_id = (select auth.uid()));"
        )
    result = CliRunner().invoke(
        main,
        ["verify", "--database-url", pg_url, "--schemas", "public",
         "--mode", "write"],
    )
    assert result.exit_code == 0, result.output
    assert "PROVEN" in result.output


@requires_docker
@requires_z3
def test_verify_cli_live_sarif_leak_end_to_end(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # End-to-end through the CLI: `pgrls verify --format sarif` on a leaking
    # policy emits a valid SARIF document (parseable, lint-consistent envelope)
    # with one `error` result pinned to the leaking policy, and still exits 1
    # (the gate fires regardless of output format).
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
        )
    result = CliRunner().invoke(
        main,
        ["verify", "--database-url", pg_url, "--schemas", "public",
         "--format", "sarif"],
    )
    assert result.exit_code == 1, result.output  # leak → exit 1
    doc = json.loads(result.output)  # valid JSON
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == _SARIF_SCHEMA
    assert doc["runs"][0]["tool"]["driver"]["name"] == "pgrls"
    [r] = doc["runs"][0]["results"]
    assert r["ruleId"] == "pgrls-anon-isolation"
    assert r["level"] == "error"
    assert (
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
        == "public.docs.p"
    )


@requires_docker
@requires_z3
def test_verify_cli_live_sarif_proven_is_clean_and_exits_zero(
    pg_conn: psycopg.Connection, pg_url: str
) -> None:
    # The complement: a properly-scoped policy → SARIF with zero results and a
    # zero exit code (the SARIF "all clear" gate state), end-to-end.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.acct (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.acct ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.acct FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.acct FOR SELECT TO public "
            "  USING (tenant_id = (select auth.uid()));"
        )
    result = CliRunner().invoke(
        main,
        ["verify", "--database-url", pg_url, "--schemas", "public",
         "--format", "sarif"],
    )
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["runs"][0]["results"] == []


@requires_docker
@requires_z3
def test_verify_cli_emit_repro_force_guard(
    pg_url: str, pg_conn: psycopg.Connection, tmp_path: Path
) -> None:
    # `--emit-repro` must not silently clobber a hand-edited reproduction: a
    # second run without --force errors (exit 2) and preserves the edit; --force
    # rewrites. Mirrors the generate/fix/init --output guard convention.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
        )
    out = tmp_path / "repro"
    runner = CliRunner()
    args = [
        "verify", "--database-url", pg_url, "--schemas", "public",
        "--emit-repro", str(out),
    ]
    r1 = runner.invoke(main, args)
    assert r1.exit_code == 1, r1.output  # leak → exit 1 (files written first)
    sqlf = out / "public_docs_p.sql"
    assert sqlf.exists()
    sqlf.write_text("-- HAND-EDITED\n" + sqlf.read_text(), encoding="utf-8")

    # second run, no --force → refuses (ToolError exit 2), edit preserved
    r2 = runner.invoke(main, args)
    assert r2.exit_code == 2, r2.output
    assert "already exists" in r2.output and "--force" in r2.output
    assert "HAND-EDITED" in sqlf.read_text()

    # --force → overwrites, back to the leak exit
    r3 = runner.invoke(main, [*args, "--force"])
    assert r3.exit_code == 1, r3.output
    assert "HAND-EDITED" not in sqlf.read_text()


@requires_docker
@requires_z3
def test_verify_cli_emit_repro_unwritable_dir_clean_error(
    pg_url: str, pg_conn: psycopg.Connection, tmp_path: Path
) -> None:
    # An unwritable --emit-repro dir must surface a clean ToolError (exit 2),
    # not a raw OSError traceback — matching init/fix/generate's write guard.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
        )
    # A regular file in the path → mkdir(parents=True) raises NotADirectoryError
    # (an OSError), independent of uid/permissions.
    blocker = tmp_path / "blocker"
    blocker.write_text("not a dir", encoding="utf-8")
    result = CliRunner().invoke(
        main,
        ["verify", "--database-url", pg_url, "--schemas", "public",
         "--emit-repro", str(blocker / "sub")],
    )
    assert result.exit_code == 2, result.output
    assert "Cannot write reproduction files" in result.output


@requires_docker
@requires_z3
def test_verify_cli_live_scoped_is_isolated(pg_conn: psycopg.Connection) -> None:
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.acct (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.acct ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.acct FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.acct FOR SELECT TO public "
            "  USING (tenant_id = (select auth.uid()));"
        )
    schema = introspect(pg_conn, schemas=["public"])
    assert _verdict(build_verification(schema), "public.acct") == "isolated"


# --- cross-tenant mode (Z3) ------------------------------------------------


def _xt(schema: Schema) -> Verification:
    return build_verification(schema, mode="cross-tenant")


def _wr(schema: Schema) -> Verification:
    return build_verification(schema, mode="write")


def test_build_verification_default_mode_is_anon() -> None:
    v = build_verification(Schema(tables=(_table("t", policies=()),)))
    assert v.mode == "anon"


# --- write mode (WITH CHECK isolation) -------------------------------------


@requires_z3
def test_write_insert_with_check_scoped_is_isolated() -> None:
    # FOR INSERT with a tenant-scoped WITH CHECK → a caller cannot stamp a row
    # for another tenant. PROVEN write-isolated.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        None, command="INSERT", with_check="tenant_id = auth.uid()"
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "isolated"


@requires_z3
def test_write_update_using_fallback_is_isolated() -> None:
    # FOR UPDATE with NO WITH CHECK: Postgres reuses USING as the new-row check,
    # so a scoped USING write-isolates. The soundness-critical fallback — if the
    # encoder ignored USING here it would falsely prove a re-stamp impossible.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = auth.uid()", command="UPDATE"),),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "isolated"


@requires_z3
def test_write_all_using_fallback_is_isolated() -> None:
    schema = Schema(
        tables=(
            _table("t", policies=(_policy("tenant_id = auth.uid()", command="ALL"),)),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "isolated"


# --- write mode covers the OLD-row gate, not just the new-row check (MF3) ---
#
# A write crosses tenants two ways: stamping a NEW row for another tenant
# (WITH CHECK), or reaching an EXISTING row of another tenant to take over or
# delete it (USING). Checking only the first proved "no cross-tenant write" on
# schemas where the second was wide open. Both exploits are live-verified on
# PG16 with a statement that reads no column (bare `DELETE FROM t` /
# `UPDATE t SET ...`), which escapes the SELECT-applicable re-check.


@requires_z3
def test_write_open_old_row_gate_lets_a_tenant_steal_a_row() -> None:
    # `USING (true) WITH CHECK (tenant = me)`: the new-row check is scoped, so
    # the old behaviour proved isolated — yet the open old-row gate lets a
    # session re-stamp ANOTHER tenant's row to itself. Verified live: the row's
    # owner changed and its body came with it.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "true", command="UPDATE", with_check="tenant_id = auth.uid()"
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "leak"


@requires_z3
def test_write_mode_covers_delete_policies() -> None:
    # A FOR DELETE policy has no WITH CHECK at all, so it contributed nothing
    # and the table proved "no cross-tenant write" while any tenant could wipe
    # it. DELETE destroys an existing row and is gated solely by its USING.
    leaky = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = auth.uid() OR is_public", command="DELETE"
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(leaky), "public.t") == "leak"

    scoped = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = auth.uid()", command="DELETE"),),
            ),
        )
    )
    assert _verdict(_wr(scoped), "public.t") == "isolated"


@requires_z3
def test_write_unscoped_open_delete_is_not_proven() -> None:
    # `FOR DELETE USING (true)` carries no tenant axis, so the cross-tenant
    # prover cannot characterize "another tenant's row" and declines — the same
    # boundary it applies to an unscoped read. The point is that it is no
    # longer PROVEN: an honest no-claim fails `--strict`, a false clear does not.
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", command="DELETE"),)),)
    )
    assert _verdict(_wr(schema), "public.t") != "isolated"


@requires_z3
def test_write_gold_standard_all_policy_stays_isolated() -> None:
    # Precision control: OR-composing the two gates must not manufacture a leak
    # on the shape `pgrls generate` emits, where both gates are the same scoped
    # predicate (they dedupe to one term).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = auth.uid()",
                        command="ALL",
                        with_check="tenant_id = auth.uid()",
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "isolated"


@requires_z3
def test_write_with_check_overrides_using() -> None:
    # WITH CHECK FULLY overrides USING for the new row (NOT AND-combined). A
    # scoped USING with `WITH CHECK (true)` lets a caller write any tenant's row,
    # so the prover must NOT say isolated — a regression that AND-ed USING in
    # would wrongly do so.
    #
    # This used to be `unverified`: checking the new-row gate alone left the
    # prover a bare `true` with no tenant axis to reason about. Now that both
    # write gates are OR-composed, the USING supplies the scoping equality and
    # the constant-true WITH CHECK makes it satisfiable for a foreign tenant, so
    # the leak is PROVEN rather than merely unclaimed — strictly stronger, and
    # exactly what the policy does (take your own row, re-stamp it to anyone).
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = auth.uid()", command="UPDATE", with_check="true"
                    ),
                ),
            ),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "leak"


@requires_z3
def test_write_unscoped_with_check_true_is_unverified_not_isolated() -> None:
    # An unscoped `WITH CHECK (true)` carries no tenant-scoping equality → the
    # prover declines (unverified), never isolated. SEC006/020/028/040 are the
    # linter fallback for this constant-true write-check.
    schema = Schema(
        tables=(
            _table("t", policies=(_policy(None, command="INSERT", with_check="true"),)),
        )
    )
    assert _verdict(_wr(schema), "public.t") == "unverified"


@requires_z3
def test_write_cross_tenant_disjunct_is_leak_with_witness() -> None:
    # A write-check with an unscoped disjunct lets a caller stamp another
    # tenant's row → proven write LEAK with a characterizing witness.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        None,
                        command="INSERT",
                        with_check="is_public OR tenant_id = (select auth.uid())",
                    ),
                ),
            ),
        )
    )
    v = _wr(schema)
    [t] = v.tables
    assert t.verdict == "leak"
    leak = next(p for p in t.proofs if p.verdict == "leak")
    assert leak.witness == {"is_public": True}


@requires_z3
def test_write_select_only_table_is_isolated_no_write_policy() -> None:
    # A SELECT-only policy never gates a write → no permissive write policy →
    # Postgres default-denies writes → trivially isolated (no proofs emitted).
    schema = Schema(
        tables=(_table("t", policies=(_policy("tenant_id = auth.uid()", command="SELECT"),)),)
    )
    v = _wr(schema)
    [t] = v.tables
    assert t.verdict == "isolated"
    assert t.proofs == ()
    assert t.note == "no permissive write policy — RLS default-denies writes"


@requires_z3
def test_write_delete_only_table_is_isolated() -> None:
    schema = Schema(
        tables=(_table("t", policies=(_policy("tenant_id = auth.uid()", command="DELETE"),)),)
    )
    assert _verdict(_wr(schema), "public.t") == "isolated"


@requires_z3
def test_write_bare_insert_is_skipped_and_isolated() -> None:
    # A bare FOR INSERT (no WITH CHECK) grants no write path (Postgres
    # default-denies it), so it emits NO proof — not a spurious "unverified".
    schema = Schema(
        tables=(_table("t", policies=(_policy(None, command="INSERT"),)),)
    )
    v = _wr(schema)
    [t] = v.tables
    assert t.verdict == "isolated"
    assert t.proofs == ()  # the bare insert contributed nothing


@requires_z3
def test_write_missing_ast_on_update_is_unverified() -> None:
    # A FOR UPDATE policy whose ASTs are absent (snapshot without parsed ASTs)
    # cannot be checked → unverified "write-check not available" (distinct from
    # the bare-insert skip above).
    policy = Policy(
        name="p",
        command="UPDATE",
        permissive=True,
        roles=("authenticated",),
        using_sql=None,
        with_check_sql=None,
        using_ast=None,
        with_check_ast=None,
    )
    schema = Schema(tables=(_table("t", policies=(policy,)),))
    v = _wr(schema)
    [t] = v.tables
    assert t.verdict == "unverified"
    [proof] = t.proofs
    assert proof.reason == "write-check not available"


@requires_z3
def test_write_restrictive_floor_composed_but_prover_abstains() -> None:
    # A permissive unscoped write-check + a restrictive scoped write floor: the
    # floor IS composed into the proof, but the cross-tenant WRITE prover needs a
    # single `<column> = <session identity>` scoping equality and can't extract
    # one from the composed `true AND tenant_id = auth.uid()` — so it abstains
    # (unverified). Sound: no possibly-wrong verdict, and the note reflects that
    # composition was attempted.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(None, command="INSERT", with_check="true"),
                    _policy(
                        None,
                        name="floor",
                        permissive=False,
                        command="INSERT",
                        with_check="tenant_id = auth.uid()",
                    ),
                ),
            ),
        )
    )
    v = _wr(schema)
    [t] = v.tables
    assert t.verdict == "unverified"
    assert t.note == "restrictive write floor composed into the proof"


@requires_z3
def test_write_mode_carried_in_json_and_sarif() -> None:
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        None,
                        command="INSERT",
                        with_check="is_public OR tenant_id = (select auth.uid())",
                    ),
                ),
            ),
        )
    )
    v = _wr(schema)
    payload = json.loads(render_json(v))
    assert payload["mode"] == "write"
    scopes = [
        p["witness_scope"]
        for tbl in payload["tables"]
        for p in tbl["policies"]
    ]
    assert "any_other_tenant" in scopes or "row" in scopes
    sarif = json.loads(render_sarif(v))
    rule_ids = {
        r["ruleId"] for r in sarif["runs"][0]["results"]
    }
    assert rule_ids == {"pgrls-write-isolation"}


@requires_z3
def test_cross_tenant_scoped_policy_is_proven() -> None:
    schema = Schema(tables=(_table("t", policies=(_policy("tenant_id = auth.uid()"),)),))
    assert _verdict(_xt(schema), "public.t") == "isolated"


@requires_z3
def test_cross_tenant_cast_scoping_is_proven() -> None:
    # The exact predicate `pgrls generate` emits — the cast is a no-op (uuid →
    # String) so the auth value stays a session symbol and the proof holds.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = current_setting('app.tenant_id', true)::uuid"),
                ),
            ),
        )
    )
    assert _verdict(_xt(schema), "public.t") == "isolated"


@requires_z3
def test_cross_tenant_or_public_is_leak_with_row_witness() -> None:
    # An `OR is_public` bypass exposes another tenant's public rows.
    schema = Schema(
        tables=(_table("t", policies=(_policy("tenant_id = auth.uid() OR is_public"),)),)
    )
    v = _xt(schema)
    [t] = v.tables
    leak = next(p for p in t.proofs if p.verdict == "leak")
    assert t.verdict == "leak"
    assert leak.witness == {"is_public": True}


@requires_z3
def test_cross_tenant_or_any_array_public_is_leak() -> None:
    # The `= ANY(ARRAY[...])` analog of the `OR is_public` bypass: an unscoped
    # membership disjunct exposes another tenant's matching rows. Was UNVERIFIED
    # before the membership encoding; now a proven leak with a row witness.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy("tenant_id = auth.uid() OR status = ANY(ARRAY['public'])"),
                ),
            ),
        )
    )
    v = _xt(schema)
    [t] = v.tables
    assert t.verdict == "leak"
    leak = next(p for p in t.proofs if p.verdict == "leak")
    assert leak.witness == {"status": "public"}


@requires_z3
def test_cross_tenant_admin_bypass_is_conditional_leak() -> None:
    # An admin disjunct lets an admin session read every tenant, but the leak
    # is conditional on the SESSION's role (not any row column) — so the row
    # witness is not self-sufficient → conditional leak (witness None), not an
    # over-claiming row.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = auth.uid() OR auth.role() = 'admin'"),),
            ),
        )
    )
    v = _xt(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness is None


@requires_z3
def test_cross_tenant_witness_not_over_claimed_on_opaque_conjunct() -> None:
    # A bypass disjunct gated by an opaque runtime value
    # (`is_public AND current_setting(...) = 'x'`) is a real leak, but pinning
    # `is_public=True` alone does NOT force it — the row witness must NOT
    # over-claim. The sufficiency gate downgrades it to a conditional leak.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = auth.uid() "
                        "OR (is_public AND current_setting('app.x') = 'y')"
                    ),
                ),
            ),
        )
    )
    v = _xt(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness is None  # NOT {"is_public": True} — that would over-claim


@requires_z3
def test_cross_tenant_unconditional_bypass_is_any_other_tenant() -> None:
    # A disjunct that is unconditionally true alongside the scoping equality
    # exposes every other-tenant row with no row condition → empty witness,
    # rendered as the `any_other_tenant` scope.
    schema = Schema(tables=(_table("t", policies=(_policy("tenant_id = auth.uid() OR true"),)),))
    v = _xt(schema)
    [t] = v.tables
    [p] = t.proofs
    assert t.verdict == "leak"
    assert p.witness == {}


@requires_z3
def test_cross_tenant_hardcoded_tenant_pins_witness() -> None:
    # A hardcoded other-tenant disjunct pins the leak to that one tenant value
    # (the discriminator IS characterizing here, unlike the don't-care cases).
    tid = "00000000-0000-0000-0000-000000000000"
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy(f"tenant_id = auth.uid() OR tenant_id = '{tid}'"),),
            ),
        )
    )
    v = _xt(schema)
    [t] = v.tables
    leak = next(p for p in t.proofs if p.verdict == "leak")
    assert t.verdict == "leak"
    assert leak.witness == {"tenant_id": tid}


@requires_z3
def test_cross_tenant_inverted_auth_is_proven_complementary() -> None:
    # THE headline: the inverted-auth policy is an anon LEAK but cross-tenant
    # ISOLATED — an authenticated tenant only sees its own rows (the IS NULL
    # branch is false when authenticated). The two modes are complementary.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("auth.uid() IS NULL OR tenant_id = auth.uid()"),),
            ),
        )
    )
    assert _verdict(build_verification(schema), "public.t") == "leak"  # anon
    assert _verdict(_xt(schema), "public.t") == "isolated"  # cross-tenant


@requires_z3
def test_cross_tenant_using_true_is_unverified_not_leak() -> None:
    # USING(true) has no scoping equality → cross-tenant makes no claim (it is
    # already caught as an anon leak). Soundness: never a false isolated.
    schema = Schema(tables=(_table("t", policies=(_policy("true"),)),))
    v = _xt(schema)
    assert _verdict(v, "public.t") == "unverified"
    assert not v.has_leak


@requires_z3
def test_cross_tenant_multi_axis_is_unverified() -> None:
    # Two distinct scoping equalities (different columns) → no single tenant
    # axis → unverified. Conservative: soundness over recall.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(_policy("tenant_id = auth.uid() OR org_id = auth.uid()"),),
            ),
        )
    )
    assert _verdict(_xt(schema), "public.t") == "unverified"


@requires_z3
def test_cross_tenant_undecidable_predicate_is_unverified() -> None:
    # An untranslatable predicate → no claim (the verifier degrades to the
    # linter), same as anon mode.
    schema = Schema(
        tables=(
            _table(
                "t",
                policies=(
                    _policy(
                        "tenant_id = ANY(string_to_array(current_setting('x'), ','))"
                    ),
                ),
            ),
        )
    )
    assert _verdict(_xt(schema), "public.t") == "unverified"


@requires_z3
def test_cross_tenant_scoped_is_anon_unverified_or_proven() -> None:
    # The plain scoped policy `tenant_id = auth.uid()` is cross-tenant PROVEN;
    # under anon it is also isolated (auth.uid() NULL → tenant_id = NULL is U,
    # no row visible). Pin both so the modes don't accidentally converge wrong.
    schema = Schema(tables=(_table("t", policies=(_policy("tenant_id = auth.uid()"),)),))
    assert _verdict(build_verification(schema), "public.t") == "isolated"
    assert _verdict(_xt(schema), "public.t") == "isolated"


# --- cross-tenant int/bigint tenant recall ---------------------------------


@requires_z3
def test_cross_tenant_int_session_cast_is_proven_isolated() -> None:
    # Recall: a sort-changing cast on the session identity
    # (`current_setting(...)::bigint`/`::int` — the predicate pgrls generate
    # emits for an integer/bigint tenant column) is now cross-tenant PROVEN
    # rather than degrading to UNVERIFIED. uuid/text already worked (those
    # casts preserve the String sort, so no session marker was lost).
    for cast in ("bigint", "int", "integer", "smallint"):
        using = f"tenant_id = current_setting('app.tenant_id', true)::{cast}"
        schema = Schema(tables=(_table("t", policies=(_policy(using),)),))
        assert _verdict(_xt(schema), "public.t") == "isolated", cast


@requires_z3
def test_cross_tenant_int_session_cast_leak_is_detected() -> None:
    # The same int-cast identity with an `OR is_public` bypass is a real
    # cross-tenant LEAK — previously invisible (the policy was UNVERIFIED).
    using = "tenant_id = current_setting('app.tenant_id', true)::bigint OR is_public"
    schema = Schema(tables=(_table("t", policies=(_policy(using),)),))
    v = _xt(schema)
    assert _verdict(v, "public.t") == "leak"
    assert v.has_leak


@requires_z3
def test_int_session_cast_anon_path_unchanged() -> None:
    # The recall fork is gated on session_mode, so the anon verdict for an
    # int-cast scoped policy is unchanged: current_setting → NULL under anon,
    # so the equality is never true → no anonymous leak → isolated.
    using = "tenant_id = current_setting('app.tenant_id', true)::bigint"
    schema = Schema(tables=(_table("t", policies=(_policy(using),)),))
    assert _verdict(build_verification(schema), "public.t") == "isolated"


@requires_z3
def test_int_session_cast_recall_is_non_vacuous() -> None:
    # The recall must be REAL, not vacuous: an int/bigint-cast scoped policy is
    # `isolated` because the predicate forces same-tenant, NOT because it admits
    # zero rows. Pin (a) exactly one tenant pair is recorded — the cast keeps
    # the session marker — and (b) the cross-tenant `is_true` is satisfiable in
    # isolation: a session CAN see its OWN tenant's rows, so the session
    # identity is a real, non-null value. A regression making the cast a
    # NULL-flagged or opaque symbol would still report `isolated` (vacuously /
    # UNVERIFIED) but fail here.
    import z3  # noqa: PLC0415

    node = _using_ast("tenant_id = current_setting('app.tenant_id', true)::bigint")
    ctx = _Context()
    ctx.session_mode = True
    assertions: list[object] = []
    tv = _lift_to_tv(_anon_3vl(node, ctx, set(_DEFAULT_AUTH_FUNCTIONS), assertions), assertions)
    assert tv is not None
    assert len(_distinct_tenant_pairs(ctx.tenant_pairs)) == 1  # the pair was recorded
    solver = z3.Solver()
    for a in assertions:
        solver.add(a)
    solver.add(tv.is_true)
    assert solver.check() == z3.sat  # the session sees its own rows — not vacuous


@requires_z3
def test_any_array_membership_is_exactly_or_of_equalities() -> None:
    # Soundness heart: `x = ANY(ARRAY[a,b,c])` is encoded as the EXACT
    # desugaring `x = a OR x = b OR x = c`, not an approximation. Build both in
    # ONE context (so `x` and the literals share Z3 vars) and assert their
    # Kleene truth AND null are logically equivalent (the negation is UNSAT) —
    # the membership branch can never drift from a hand-written OR chain.
    import z3  # noqa: PLC0415

    # Cover both the bare-literal form and the per-element-cast form that
    # `pg_get_expr` actually emits for an introspected `IN (…)`
    # (`= ANY (ARRAY['a'::text, 'b'::text])`) — the cast elements must resolve
    # through the same path as the hand-written `=`.
    pairs = (
        ("x = ANY(ARRAY[1,2,3])", "x = 1 OR x = 2 OR x = 3"),
        (
            "x = ANY(ARRAY['a'::text,'b'::text])",
            "x = 'a'::text OR x = 'b'::text",
        ),
    )
    for any_sql, or_sql in pairs:
        ctx = _Context()
        assertions: list[object] = []
        any_tv = _anon_3vl(_using_ast(any_sql), ctx, set(), assertions)
        or_tv = _anon_3vl(_using_ast(or_sql), ctx, set(), assertions)
        assert any_tv is not None and or_tv is not None
        solver = z3.Solver()
        for a in assertions:
            solver.add(a)
        for field in ("is_true", "is_null"):
            solver.push()
            solver.add(z3.Not(getattr(any_tv, field) == getattr(or_tv, field)))
            assert solver.check() == z3.unsat, (
                f"{field} of {any_sql!r} must match the OR chain"
            )
            solver.pop()


# --- cross-tenant renderers ------------------------------------------------


@requires_z3
def test_cross_tenant_render_text_phrasing() -> None:
    schema = Schema(
        tables=(
            _table("safe", policies=(_policy("tenant_id = auth.uid()"),)),
            _table("leaky", policies=(_policy("tenant_id = auth.uid() OR is_public"),)),
        )
    )
    out = render_text(_xt(schema))
    assert "no cross-tenant read" in out
    assert "a row of another tenant with is_public=True is readable" in out
    # the anon-only phrasings must NOT appear in cross-tenant output
    assert "anonymously readable" not in out


def test_cross_tenant_witness_phrase_unconditional_says_any_other_tenant() -> None:
    # The unconditional cross-tenant leak ({} witness) must read "a row of ANY
    # other tenant" — matching the emitted repro (repro.py) and the README.
    # Regression: verify.py once said "another tenant" here while repro/README
    # said "any other tenant", diverging for the same verdict across surfaces.
    assert (
        _witness_phrase({}, mode="cross-tenant")
        == "a row of any other tenant is readable"
    )
    # the characterizing-row and conditional branches are unchanged
    assert _witness_phrase({"is_public": True}, mode="cross-tenant") == (
        "a row of another tenant with is_public=True is readable"
    )
    assert _witness_phrase(None, mode="cross-tenant") == (
        "a conditional cross-tenant leak — no single row characterizes it"
    )


@requires_z3
def test_cross_tenant_render_json_mode_and_scope() -> None:
    schema = Schema(
        tables=(
            _table("u", policies=(_policy("tenant_id = auth.uid() OR true"),)),
        )
    )
    payload = json.loads(render_json(_xt(schema)))
    assert payload["mode"] == "cross-tenant"
    p = payload["tables"][0]["policies"][0]
    assert p["witness_scope"] == "any_other_tenant"
    assert p["witness"] == {}


def test_anon_render_json_records_mode() -> None:
    # Regression: the default mode is recorded in JSON (no Z3 needed — a
    # policy-free table is trivially isolated).
    payload = json.loads(
        render_json(build_verification(Schema(tables=(_table("t", policies=()),))))
    )
    assert payload["mode"] == "anon"


# --- cross-tenant CLI ------------------------------------------------------


def test_verify_cli_mode_option_in_help() -> None:
    result = CliRunner().invoke(main, ["verify", "--help"])
    assert result.exit_code == 0
    assert "--mode" in result.output and "cross-tenant" in result.output


@requires_docker
@requires_z3
def test_verify_cli_emit_repro_cross_tenant(
    pg_url: str, pg_conn: psycopg.Connection, tmp_path: Path
) -> None:
    # `--mode cross-tenant --emit-repro` writes a cross-tenant reproduction for
    # each leak (exit 1) — it is no longer rejected.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs "
            "  (id bigint PRIMARY KEY, tenant_id uuid, is_public boolean);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (tenant_id = auth.uid() OR is_public);"
        )
    out = tmp_path / "xt"
    result = CliRunner().invoke(
        main,
        [
            "verify", "--mode", "cross-tenant", "--database-url", pg_url,
            "--schemas", "public", "--emit-repro", str(out),
        ],
    )
    assert result.exit_code == 1, result.output  # leak → exit 1
    sqlf = out / "public_docs_p.sql"
    assert sqlf.exists()
    body = sqlf.read_text()
    assert "cross-tenant leak reproduction" in body
    assert "set_config('request.jwt.claim.sub'" in body


@requires_docker
@requires_z3
def test_verify_cli_live_cross_tenant_leak_exits_one(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # End-to-end: an `OR is_public` bypass is a cross-tenant LEAK → exit 1, and
    # the report frames the row as another tenant's.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.docs "
            "  (id bigint PRIMARY KEY, tenant_id uuid, is_public boolean);"
            "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.docs FOR SELECT TO public "
            "  USING (tenant_id = auth.uid() OR is_public);"
        )
    result = CliRunner().invoke(
        main,
        [
            "verify",
            "--mode",
            "cross-tenant",
            "--database-url",
            pg_url,
            "--schemas",
            "public",
        ],
    )
    assert result.exit_code == 1, result.output
    assert "LEAK" in result.output and "another tenant" in result.output


@requires_docker
@requires_z3
def test_verify_live_cross_tenant_scoped_is_isolated(
    pg_conn: psycopg.Connection,
) -> None:
    # The gold-standard `pgrls generate` shape is cross-tenant PROVEN end-to-end.
    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        cur.execute(
            "CREATE TABLE public.acct (id bigint PRIMARY KEY, tenant_id uuid);"
            "ALTER TABLE public.acct ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE public.acct FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY p ON public.acct FOR SELECT TO public "
            "  USING (tenant_id = (select auth.uid()));"
        )
    schema = introspect(pg_conn, schemas=["public"])
    assert _verdict(_xt(schema), "public.acct") == "isolated"


# --- escalation mode (SEC048 owner-reachability) ---------------------------


def _owned(
    name: str,
    owner: str,
    *,
    force: bool = False,
    policies: tuple[Policy, ...] = (),
    rls: bool = True,
) -> Table:
    """A table with an explicit owner + FORCE flag, for escalation tests."""
    return Table(
        schema="public",
        name=name,
        rls_enabled=rls,
        force_rls=force,
        owner=owner,
        policies=policies,
    )


def _reach(*members_to_owners: tuple[str, tuple[str, ...]]) -> tuple[OwnerReachableMember, ...]:
    return tuple(
        OwnerReachableMember(member=m, via_owners=owners, member_can_login=True)
        for m, owners in members_to_owners
    )


def _esc(schema: Schema) -> Verification:
    return build_verification(schema, mode="escalation")


@requires_z3
def test_escalation_isolated_table_reachable_owner_is_leak() -> None:
    # A cross-tenant-isolated table owned by a reachable owner, not FORCE'd:
    # the reachable low-trust role bypasses the proven isolation -> LEAK.
    schema = Schema(
        tables=(_owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid()"),)),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    v = _esc(schema)
    assert v.mode == "escalation"
    assert _verdict(v, "public.docs") == "leak"
    assert v.has_leak
    [t] = v.tables
    # The reaching role + owner are carried in the note (surfaced in text/sarif).
    assert t.note is not None and "lowtrust" in t.note and "app_owner" in t.note
    [proof] = t.proofs
    assert proof.witness == {}  # every row (unconditional bypass)


@requires_z3
def test_escalation_forced_table_is_no_finding() -> None:
    # FORCE'd: the owner is itself RLS-scoped -> no bypass (SEC048 wouldn't fire).
    schema = Schema(
        tables=(
            _owned("docs", "app_owner", force=True, policies=(_policy("tenant_id = auth.uid()"),)),
        ),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    assert _esc(schema).tables == ()


@requires_z3
def test_escalation_owner_not_reachable_is_no_finding() -> None:
    # No low-trust role reaches this table's owner -> not a candidate.
    schema = Schema(
        tables=(_owned("docs", "other_owner", policies=(_policy("tenant_id = auth.uid()"),)),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    assert _esc(schema).tables == ()


@requires_z3
def test_escalation_default_deny_table_is_leak() -> None:
    # RLS on, no permissive policy (default-deny — the strongest isolation):
    # the owner bypass exposes every row the default-deny hid -> LEAK.
    schema = Schema(
        tables=(_owned("docs", "app_owner", policies=()),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    assert _verdict(_esc(schema), "public.docs") == "leak"


@requires_z3
def test_escalation_non_scoping_policy_is_unverified() -> None:
    # USING(true) has no provable tenant-scoping equality -> the cross-tenant
    # prover abstains, so escalation cannot prove a cross-tenant leak -> UNVERIFIED.
    schema = Schema(
        tables=(_owned("docs", "app_owner", policies=(_policy("true"),)),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    assert _verdict(_esc(schema), "public.docs") == "unverified"


@requires_z3
def test_escalation_partial_cross_tenant_leak_is_still_a_leak() -> None:
    # The policy is scoped but only PARTIALLY leaks cross-tenant (an is_public
    # escape): a direct cross-tenant session reads only the public rows, but the
    # owner bypass reads EVERY row — incl. the other tenants' private rows. The
    # bypass therefore exposes strictly more than the cross-tenant leak -> LEAK,
    # not a false "exposes nothing new" clear.
    schema = Schema(
        tables=(
            _owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid() OR is_public"),)),
        ),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    [t] = _esc(schema).tables
    assert t.verdict == "leak"
    assert t.note is not None and "non-public" in t.note  # explains the excess


@requires_z3
def test_escalation_total_cross_tenant_leak_is_ceded_isolated() -> None:
    # The policy leaks EVERY row cross-tenant (an `OR true` tautology — the
    # prover's witness is {}): the RLS already exposes all rows to a direct
    # session, so the owner bypass exposes nothing new -> ISOLATED, ceded to
    # verify --mode cross-tenant.
    schema = Schema(
        tables=(
            _owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid() OR true"),)),
        ),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    [t] = _esc(schema).tables
    assert t.verdict == "isolated"
    assert t.note is not None and "every row cross-tenant" in t.note


@requires_z3
def test_escalation_rls_off_table_is_no_finding() -> None:
    schema = Schema(
        tables=(_owned("docs", "app_owner", rls=False, policies=()),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    assert _esc(schema).tables == ()


@requires_z3
def test_escalation_lists_all_reaching_roles() -> None:
    schema = Schema(
        tables=(_owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid()"),)),),
        owner_reachable_members=_reach(
            ("anon", ("app_owner",)), ("authenticated", ("app_owner",))
        ),
    )
    [t] = _esc(schema).tables
    assert t.note is not None and "anon" in t.note and "authenticated" in t.note


def test_escalation_empty_result_renders_mode_specific_message() -> None:
    schema = Schema(tables=(), owner_reachable_members=())
    assert "No reachable escalation paths" in render_text(_esc(schema))


@requires_z3
def test_escalation_text_and_sarif_surface_the_path() -> None:
    schema = Schema(
        tables=(_owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid()"),)),),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
    )
    v = _esc(schema)
    text = render_text(v)
    assert "LEAK" in text and "app_owner" in text and "lowtrust" in text
    sarif = json.loads(render_sarif(v))
    [result] = sarif["runs"][0]["results"]
    assert result["ruleId"] == "pgrls-escalation-isolation"
    assert result["level"] == "error"
    assert "app_owner" in result["message"]["text"]


# --- escalation mode: SEC042 anon-callable SECDEF bodies -------------------


def _anon_tbl(name: str, using: str, *, anon_grant: bool = True) -> Table:
    # `anon_grant` defaults on: "anon already reads this table directly" is a
    # claim about PRIVILEGES as well as predicates. Measured on PG16, a
    # `USING (true)` table with no grant to anon is `permission denied` on a
    # direct read while an anon-callable SECDEF function over it returns every
    # row — so a cede without the grant clears the only real door.
    from pgrls.model import Grant

    return Table(
        schema="public",
        name=name,
        rls_enabled=True,
        force_rls=False,
        policies=(_policy(using),),
        grants=(Grant(role="anon", privileges=("SELECT",)),) if anon_grant else (),
    )


def _secdef(
    body: str,
    *,
    qname: str = "public.read_secret",
    roles: tuple[str, ...] = ("anon",),
    bypass: bool = True,
    lang: str = "sql",
) -> SecdefFunction:
    return SecdefFunction(
        qualified_name=qname, body=body, language=lang,
        execute_roles=roles, owner_bypasses_rls=bypass,
    )


@requires_z3
def test_escalation_anon_secdef_reading_isolated_table_is_leak() -> None:
    # An anon-EXECUTE-able SECURITY DEFINER function owned by an RLS-exempt role
    # whose body reads an anon-ISOLATED table → an anon caller reads rows its
    # own RLS would deny → LEAK.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.qualified_name == "public.read_secret"
    assert t.verdict == "leak"
    assert t.note is not None and "SECURITY DEFINER" in t.note and "anon" in t.note
    assert "secret" in t.note


@requires_z3
def test_escalation_opaque_plpgsql_secdef_is_unverified() -> None:
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("BEGIN RETURN; END", lang="plpgsql"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"
    assert t.note is not None and "opaque" in t.note


@requires_z3
def test_escalation_secdef_not_anon_executable_is_no_finding() -> None:
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("SELECT * FROM secret", roles=("authenticated",)),),
    )
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
def test_escalation_secdef_owner_not_rls_exempt_is_no_finding() -> None:
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("SELECT * FROM secret", bypass=False),),
    )
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
def test_escalation_secdef_reading_total_anon_leak_is_ceded_isolated() -> None:
    # The read table already leaks every row to anon (USING true), so the
    # function exposes nothing new → ISOLATED (ceded to verify --mode anon).
    schema = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "isolated"
    assert t.note is not None and "nothing new" in t.note


@requires_z3
def test_escalation_secdef_reading_partial_anon_leak_is_leak() -> None:
    # The read table only partially leaks to anon (is_public rows); the SECDEF
    # bypass exposes the rest → LEAK.
    schema = Schema(
        tables=(_anon_tbl("secret", "is_public"),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak"


@requires_z3
def test_escalation_combines_owner_and_secdef_findings() -> None:
    # One escalation run surfaces both an owner-reachability LEAK and a SECDEF
    # LEAK, sorted by location.
    schema = Schema(
        tables=(
            _owned("docs", "app_owner", policies=(_policy("tenant_id = auth.uid()"),)),
            _anon_tbl("secret", "tenant_id = auth.uid()"),
        ),
        owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    v = build_verification(schema, mode="escalation")
    locs = {t.qualified_name: t.verdict for t in v.tables}
    assert locs == {"public.docs": "leak", "public.read_secret": "leak"}


@requires_z3
def test_escalation_opaque_overload_blocks_isolated_cede() -> None:
    # Two anon-exposed RLS-exempt overloads of one function: the analyzable SQL
    # body reads a table anon already leaks totally (would cede to ISOLATED),
    # but the sibling PL/pgSQL overload is opaque and might read a different
    # protected table — so the function must NOT be cleared. UNVERIFIED, not a
    # false ISOLATED.
    schema = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(
            _secdef("SELECT * FROM secret", qname="public.f"),
            _secdef("BEGIN RETURN; END", qname="public.f", lang="plpgsql"),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.qualified_name == "public.f"
    assert t.verdict == "unverified"
    assert t.note is not None and "opaque" in t.note


def _view(name: str, base: str = "secret") -> "View":
    return View(
        schema="public", name=name, is_materialized=False,
        security_invoker=False, security_barrier=False,
        definition=f"SELECT * FROM {base}", references=(("public", base),),
        security_definer_calls=(),
    )


@requires_z3
def test_escalation_secdef_reading_via_view_is_unverified_not_cleared() -> None:
    # A SECDEF body that reads an RLS table THROUGH A VIEW (the dominant
    # PostgREST/Supabase shape) must not be silently cleared — the view is a
    # source we can't see through, so abstain (UNVERIFIED), never "no finding".
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        views=(_view("secret_view"),),
        security_definer_functions=(_secdef("SELECT * FROM secret_view"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"
    assert t.note is not None and "view" in t.note


@requires_z3
def test_escalation_secdef_reading_via_function_call_is_unverified() -> None:
    # A set-returning function call in FROM is a source we can't see through.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("SELECT * FROM inner_reader()"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"


@requires_z3
def test_escalation_secdef_scalar_function_call_read_is_unverified() -> None:
    # SOUNDNESS: a scalar function call (`SELECT get_secret()`) is a data source
    # the range-var walk never surfaces — get_secret may read a protected table
    # through the SECDEF owner's bypass. It must abstain (UNVERIFIED), not be
    # silently cleared. (A `RangeFunction` in FROM was already abstained; a
    # scalar `FuncCall` in the target list / WHERE was not.)
    for body in (
        "SELECT get_secret()",
        "SELECT 1 WHERE secret_leaks()",
        "SELECT coalesce(get_secret(), 0)",
    ):
        schema = Schema(
            tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
            security_definer_functions=(_secdef(body),),
        )
        [t] = build_verification(schema, mode="escalation").tables
        assert t.verdict == "unverified", body


@requires_z3
def test_escalation_secdef_auth_call_in_body_does_not_block_a_real_read() -> None:
    # Recall preserved: an auth/session call (`auth.uid()`) does not read a user
    # table, so it must NOT trigger the scalar-call abstention — a body that
    # directly reads an isolated table while filtering on auth.uid() is still a
    # proven LEAK, not downgraded to UNVERIFIED.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("SELECT * FROM secret WHERE tenant_id = auth.uid()"),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak"


@requires_z3
def test_escalation_secdef_reading_only_non_rls_table_is_no_finding() -> None:
    # Precision retained: a body whose every source is a known NON-RLS base
    # table provably reads no protected data → not a finding (not UNVERIFIED).
    public_cfg = Table(
        schema="public", name="app_config", rls_enabled=False,
        force_rls=False, policies=(),
    )
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"), public_cfg),
        security_definer_functions=(_secdef("SELECT * FROM app_config"),),
    )
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
def test_escalation_secdef_bare_builtin_over_non_rls_table_is_no_finding() -> None:
    # A bare built-in (`count`) reads no user table — an introspected body stores
    # builtins UNqualified, so the opaque-funccall check must recognize them or
    # it would wrongly abstain (UNVERIFIED) on a benign `SELECT count(*) FROM
    # <non-RLS table>`. Still no finding, not UNVERIFIED.
    public_cfg = Table(
        schema="public", name="app_config", rls_enabled=False,
        force_rls=False, policies=(),
    )
    for body in ("SELECT count(*) FROM app_config", "SELECT max(id) FROM app_config"):
        schema = Schema(
            tables=(_anon_tbl("secret", "tenant_id = auth.uid()"), public_cfg),
            security_definer_functions=(_secdef(body),),
        )
        assert build_verification(schema, mode="escalation").tables == (), body


@requires_z3
def test_escalation_honors_configured_anon_roles() -> None:
    # SEC042's anon_roles is configurable; escalation must honor it. A function
    # EXECUTE-able only by a renamed anon role (web_anon) is missed under the
    # default {anon, PUBLIC} but proven when web_anon is the configured set.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("SELECT * FROM secret", roles=("web_anon",)),
        ),
    )
    assert build_verification(schema, mode="escalation").tables == ()
    [t] = build_verification(
        schema, mode="escalation", anon_roles={"web_anon"}
    ).tables
    assert t.verdict == "leak"


@requires_z3
def test_escalation_same_named_cte_shadowing_rls_table_is_unverified() -> None:
    # `WITH secret AS (SELECT * FROM secret) ...` — the body parser treats the
    # bare ref as the CTE and hides the real read of the protected table inside
    # the CTE definition. A CTE whose name collides with a base table is a blind
    # spot → abstain (UNVERIFIED), never silently clear a real leak.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("WITH secret AS (SELECT * FROM secret) SELECT * FROM secret"),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"


@requires_z3
def test_escalation_cte_name_does_not_bleed_across_statements() -> None:
    # A CTE defined in statement 1 must not suppress a same-named *relation* ref
    # in statement 2 (CTE scope is per-statement). Here statement 2 reads an
    # unseen view → UNVERIFIED, not a silent clear.
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        views=(_view("secret_view"),),
        security_definer_functions=(
            _secdef("WITH secret_view AS (SELECT 1) SELECT 1; SELECT * FROM secret_view"),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"


@requires_z3
def test_escalation_benign_cte_over_base_table_still_resolves() -> None:
    # A CTE whose name does NOT collide with a base table, reading only a known
    # non-RLS base table, is still provably clean → no finding (no over-abstain).
    public_cfg = Table(
        schema="public", name="app_config", rls_enabled=False,
        force_rls=False, policies=(),
    )
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"), public_cfg),
        security_definer_functions=(
            _secdef("WITH cfg AS (SELECT * FROM app_config) SELECT * FROM cfg"),
        ),
    )
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
def test_escalation_qualified_read_inside_shadowing_cte_is_leak() -> None:
    # If the read inside a same-named CTE is schema-QUALIFIED, the body parser
    # resolves it unambiguously to the RLS table (the shadow only affects bare
    # refs) → proven LEAK, the stronger correct verdict (not just UNVERIFIED).
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef(
                "WITH secret AS (SELECT * FROM public.secret) SELECT * FROM secret"
            ),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak"


@requires_z3
def test_escalation_secdef_leak_renders_in_text_and_sarif() -> None:
    # A SEC042 SECDEF LEAK and an opaque-body UNVERIFIED render correctly across
    # text and SARIF (SARIF: LEAK is one error result at the function, located
    # via logicalLocations; the UNVERIFIED is omitted by default and a note
    # under --strict — its ruleId defined in the driver).
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("SELECT * FROM secret", qname="public.read_iso"),
            _secdef("BEGIN END", qname="public.opaque_fn", lang="plpgsql"),
        ),
    )
    v = build_verification(schema, mode="escalation")
    text = render_text(v)
    assert "public.read_iso" in text and "LEAK" in text
    assert "public.opaque_fn" in text and "UNVERIFIED" in text

    run = json.loads(render_sarif(v))["runs"][0]
    leaks = [r for r in run["results"] if r["level"] == "error"]
    assert len(leaks) == 1
    assert leaks[0]["ruleId"] == "pgrls-escalation-isolation"
    fqn = leaks[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
    assert fqn.startswith("public.read_iso")
    # default: the UNVERIFIED opaque fn is not a result
    assert all("opaque_fn" not in json.dumps(r) for r in run["results"])

    strict = json.loads(render_sarif(v, strict=True))["runs"][0]
    notes = [r for r in strict["results"] if r["level"] == "note"]
    assert len(notes) == 1 and "opaque_fn" in json.dumps(notes[0])
    defined = {r["id"] for r in strict["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in defined for r in strict["results"])


# --- verify --against : leak diff / "no new provable leak" PR gate ----------


def _iso_schema() -> Schema:
    return Schema(
        tables=(_table("docs", policies=(_policy("tenant_id = auth.uid()", command="SELECT"),)),)
    )


def _leak_schema() -> Schema:
    return Schema(
        tables=(
            _table(
                "docs",
                policies=(
                    _policy(
                        "auth.uid() IS NULL OR tenant_id = auth.uid()", command="SELECT"
                    ),
                ),
            ),
        )
    )


@requires_z3
def test_against_reports_a_newly_introduced_leak() -> None:
    delta = diff_verifications(
        build_verification(_iso_schema()), build_verification(_leak_schema())
    )
    assert delta.summary == {
        "new_leaks": 1,
        "preexisting_leaks": 0,
        "fixed_leaks": 0,
        "new_unverified": 0,
    }
    assert delta.new_leaks[0].qualified_name == "public.docs"


@requires_z3
def test_against_a_preexisting_leak_is_not_new() -> None:
    delta = diff_verifications(
        build_verification(_leak_schema()), build_verification(_leak_schema())
    )
    assert delta.summary["new_leaks"] == 0
    assert delta.summary["preexisting_leaks"] == 1


@requires_z3
def test_against_a_fixed_leak_is_reported() -> None:
    delta = diff_verifications(
        build_verification(_leak_schema()), build_verification(_iso_schema())
    )
    assert delta.summary["new_leaks"] == 0
    assert delta.fixed_leaks == ("public.docs",)


@requires_z3
def test_against_a_new_leaking_table_counts_as_new() -> None:
    # base has no RLS tables; head adds a leaking one → the leak is introduced.
    base = build_verification(Schema(tables=(_table("unrelated", rls=False),)))
    delta = diff_verifications(base, build_verification(_leak_schema()))
    assert delta.summary["new_leaks"] == 1


def test_against_base_unverified_is_never_counted_new() -> None:
    # Soundness: a base that could not be PROVEN isolated is not a baseline —
    # a head leak there is pre-existing, never attributed to the change.
    base = Verification(
        (
            TableVerdict(
                "public.docs",
                "unverified",
                None,
                (PolicyProof("p", "unverified", None, "outside fragment"),),
            ),
        ),
        "anon",
    )
    head = Verification(
        (TableVerdict("public.docs", "leak", None, (PolicyProof("p", "leak", {}, None),)),),
        "anon",
    )
    delta = diff_verifications(base, head)
    assert delta.summary["new_leaks"] == 0
    assert delta.summary["preexisting_leaks"] == 1


def test_against_a_leak_that_became_unverified_is_not_reported_fixed() -> None:
    # Symmetric to the base-unverified guard: a base LEAK whose head verdict is
    # merely UNVERIFIED (the change made it unprovable, not proven isolated) is
    # NOT "fixed" — it may still leak. Only a proven-ISOLATED (or dropped) head
    # counts as fixed.
    base = Verification(
        (TableVerdict("public.docs", "leak", None, (PolicyProof("p", "leak", {}, None),)),),
        "anon",
    )
    head = Verification(
        (
            TableVerdict(
                "public.docs",
                "unverified",
                None,
                (PolicyProof("p", "unverified", None, "outside fragment"),),
            ),
        ),
        "anon",
    )
    delta = diff_verifications(base, head)
    assert delta.fixed_leaks == ()
    assert delta.summary["fixed_leaks"] == 0


def test_against_isolated_to_unverified_is_new_unverified() -> None:
    base = Verification((TableVerdict("public.docs", "isolated", None, ()),), "anon")
    head = Verification(
        (
            TableVerdict(
                "public.docs", "unverified", None, (PolicyProof("p", "unverified", None, "r"),)
            ),
        ),
        "anon",
    )
    delta = diff_verifications(base, head)
    assert delta.summary["new_unverified"] == 1
    assert delta.summary["new_leaks"] == 0


@requires_z3
def test_render_delta_text_flags_new_and_clean() -> None:
    dirty = render_delta_text(
        diff_verifications(
            build_verification(_iso_schema()), build_verification(_leak_schema())
        )
    )
    assert "NEW leaks introduced" in dirty and "public.docs" in dirty
    clean = render_delta_text(
        diff_verifications(
            build_verification(_iso_schema()), build_verification(_iso_schema())
        )
    )
    assert "No new leaks introduced" in clean


@requires_z3
def test_render_delta_json_shape() -> None:
    d = json.loads(
        render_delta_json(
            diff_verifications(
                build_verification(_leak_schema()), build_verification(_iso_schema())
            )
        )
    )
    assert d["against"] is True
    assert d["mode"] == "anon"
    assert d["fixed_leaks"] == ["public.docs"]
    assert d["summary"]["new_leaks"] == 0


@requires_z3
def test_verify_against_cli_new_leak_exits_one(tmp_path, monkeypatch) -> None:
    # End-to-end CLI glue, offline: head is the live schema (monkeypatched),
    # base is a committed snapshot. A newly-introduced leak exits 1.
    from pgrls import cli
    from pgrls.config import load_config

    base = tmp_path / "base.json"
    base.write_text(json.dumps(_iso_schema().to_snapshot()), encoding="utf-8")
    cfg = load_config(None)
    monkeypatch.setattr(
        cli, "_connect_and_introspect", lambda **kw: (cfg, _leak_schema())
    )
    result = CliRunner().invoke(
        main, ["verify", "--database-url", "postgres://x", "--against", str(base)]
    )
    assert result.exit_code == 1, result.output
    assert "NEW leaks" in result.output and "public.docs" in result.output


@requires_z3
def test_verify_against_cli_no_new_leak_exits_zero(tmp_path, monkeypatch) -> None:
    # Base already leaks; head leaks the same → nothing NEW → gate passes (0).
    from pgrls import cli
    from pgrls.config import load_config

    base = tmp_path / "base.json"
    base.write_text(json.dumps(_leak_schema().to_snapshot()), encoding="utf-8")
    cfg = load_config(None)
    monkeypatch.setattr(
        cli, "_connect_and_introspect", lambda **kw: (cfg, _leak_schema())
    )
    result = CliRunner().invoke(
        main, ["verify", "--database-url", "postgres://x", "--against", str(base)]
    )
    assert result.exit_code == 0, result.output
    assert "No new leaks introduced" in result.output


@requires_docker
@requires_z3
def test_restrictive_floor_composition_matches_postgres(pg_url: str) -> None:
    # Soundness of the whole-table composition: the composed permissive ∧
    # restrictive verdict must match what a real anonymous session actually
    # sees — a blocking floor → ISOLATED (0 rows), a non-blocking one → LEAK.
    cases = [
        ("USING (true)", "USING (false)", "isolated"),
        ("USING (true)", "USING (tenant_id IS NOT NULL)", "leak"),
        (
            "USING (is_public OR tenant_id = auth.uid())",
            "USING (tenant_id = auth.uid())",
            "isolated",
        ),
    ]
    for perm, floor, expected in cases:
        with psycopg.connect(pg_url, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS t CASCADE;")
            cur.execute(_AUTH_STUB)
            cur.execute(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE "
                "rolname='anon') THEN CREATE ROLE anon NOLOGIN NOSUPERUSER "
                "NOBYPASSRLS; END IF; END $$;"
            )
            cur.execute("CREATE TABLE t (id int, tenant_id uuid, is_public boolean);")
            cur.execute("GRANT SELECT ON t TO anon;")
            cur.execute(
                "ALTER TABLE t ENABLE ROW LEVEL SECURITY;"
                "ALTER TABLE t FORCE ROW LEVEL SECURITY;"
            )
            cur.execute(f"CREATE POLICY perm ON t FOR SELECT TO anon {perm};")
            cur.execute(
                f"CREATE POLICY floor ON t AS RESTRICTIVE FOR SELECT TO anon {floor};"
            )
            cur.execute("INSERT INTO t VALUES (1, gen_random_uuid(), true);")
            schema = introspect(conn, schemas=["public"])
        verdict = _verdict(build_verification(schema), "public.t")
        assert verdict == expected, f"{perm} + {floor}: pgrls proved {verdict}"
        # ...and it must match what a live anonymous session sees (rolled back).
        with psycopg.connect(pg_url) as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE anon;")
            cur.execute("SELECT count(*) FROM t;")
            observed = "leak" if cur.fetchone()[0] else "isolated"
            conn.rollback()
        assert verdict == observed, (
            f"{perm} + {floor}: pgrls={verdict} but a live anon session saw "
            f"{observed} — the composition is unsound"
        )


@requires_docker
@requires_z3
def test_verify_anon_role_gate_matches_live_anon_session(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    # The role gate, grounded in real Postgres RLS: `verify --mode anon` must
    # agree with what an actual anonymous session sees.
    #   docs_anon   — inverted-auth policy TO anon           → a real anon leak
    #   docs_authed — the SAME shape but TO authenticated    → ISOLATED (the
    #                 fix: anon is not a member of authenticated, so it can
    #                 never invoke the policy; verify used to false-LEAK here)
    #   docs_reader — USING(true) TO app_reader, GRANT app_reader TO anon → a
    #                 leak the membership closure must find (anon inherits it)
    def _ensure_role(cur: psycopg.Cursor, name: str) -> None:
        cur.execute(
            f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE "
            f"rolname='{name}') THEN CREATE ROLE {name} NOLOGIN NOSUPERUSER "
            f"NOBYPASSRLS; END IF; END $$;"
        )

    with pg_conn.cursor() as cur:
        cur.execute(_AUTH_STUB)
        for role in ("anon", "authenticated", "app_reader"):
            _ensure_role(cur, role)
        cur.execute("GRANT app_reader TO anon;")  # anon inherits app_reader
        for name in ("docs_anon", "docs_authed", "docs_reader"):
            cur.execute(
                f"CREATE TABLE {name} (id int, tenant_id uuid);"
                f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;"
                f"INSERT INTO {name} VALUES (1, gen_random_uuid());"
            )
        cur.execute("GRANT SELECT ON docs_anon TO anon;")
        cur.execute("GRANT SELECT ON docs_authed TO anon;")
        cur.execute("GRANT SELECT ON docs_reader TO app_reader;")
        cur.execute(
            "CREATE POLICY p ON docs_anon FOR SELECT TO anon "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
            "CREATE POLICY p ON docs_authed FOR SELECT TO authenticated "
            "  USING (auth.uid() IS NULL OR tenant_id = auth.uid());"
            "CREATE POLICY p ON docs_reader FOR SELECT TO app_reader USING (true);"
        )

    schema = introspect(pg_conn, schemas=["public"])
    # The `pg_auth_members` closure input must be captured on the live path.
    assert schema.role_memberships is not None
    assert any(
        e.member == "anon" and e.role == "app_reader"
        for e in schema.role_memberships
    )

    v = build_verification(schema, mode="anon")
    static = {t.qualified_name: t.verdict for t in v.tables}
    expected = {
        "public.docs_anon": "leak",
        "public.docs_authed": "isolated",  # the fix — was a false LEAK
        "public.docs_reader": "leak",  # via the anon ∈ app_reader closure
    }
    assert {k: static.get(k) for k in expected} == expected, static

    # Ground each static verdict in what a real anonymous session actually sees.
    for name, verdict in expected.items():
        table = name.split(".", 1)[1]
        with psycopg.connect(pg_url) as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE anon;")
            cur.execute(f"SELECT count(*) FROM {table};")
            observed = "leak" if cur.fetchone()[0] else "isolated"
            conn.rollback()
        assert observed == verdict, (
            f"{name}: pgrls proved {verdict} but a live anon session saw "
            f"{observed} — the role gate is unsound"
        )


def test_every_mode_is_covered_by_the_sarif_lookups() -> None:
    """Adding a `--mode` must not crash `--format sarif`.

    `render_sarif` indexes `_SARIF_RULE_ID` / `_SARIF_RULE_TITLE` by mode with
    `[]`, so a mode missing from either raises KeyError at render time rather
    than degrading. That is exactly what happened when `reachability` was
    added: text and json rendered fine and sarif died. Assert coverage off the
    `Mode` literal itself, so the next mode is caught by this test instead of
    by a user's CI.
    """
    from typing import get_args

    from pgrls.verify import _SARIF_RULE_ID, _SARIF_RULE_TITLE, Mode

    modes = set(get_args(Mode))
    assert modes <= set(_SARIF_RULE_ID), (
        f"modes missing a SARIF ruleId: {modes - set(_SARIF_RULE_ID)}"
    )
    assert modes <= set(_SARIF_RULE_TITLE), (
        f"modes missing a SARIF title: {modes - set(_SARIF_RULE_TITLE)}"
    )
    # Distinct ruleIds — GitHub Code Scanning groups by ruleId, so two modes
    # sharing one would merge unrelated findings in the UI.
    ids = [_SARIF_RULE_ID[m] for m in modes]
    assert len(ids) == len(set(ids)), f"duplicate SARIF ruleIds: {ids}"


# --- reachability: chains, owner-equivalence, undecidable membership --------


def _rv_table(name: str, owner: str, *, force: bool = False):
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Policy, Table

    pred = "tenant_id = (SELECT current_setting('app.tenant', true))"
    return Table(
        schema="public",
        name=name,
        rls_enabled=True,
        force_rls=force,
        columns=("id", "tenant_id"),
        owner=owner,
        policies=(
            Policy(
                name="p",
                command="SELECT",
                permissive=True,
                roles=("PUBLIC",),
                using_sql=pred,
                with_check_sql=None,
                using_ast=parse_expr(pred),
                with_check_ast=None,
            ),
        ),
    )


def _rv_view(
    name: str,
    owner: str,
    refs: tuple[tuple[str, str], ...],
    *,
    invoker: bool = False,
    bypass: bool = False,
    superuser: bool = False,
    anon_grant: bool = True,
    direct: tuple[tuple[str, str], ...] | None = None,
    grants=None,
    column_grants=(),
):
    from pgrls.model import Grant, View

    if grants is None:
        grants = (Grant(role="anon", privileges=("SELECT",)),) if anon_grant else ()
    return View(
        schema="public",
        name=name,
        is_materialized=False,
        security_invoker=invoker,
        security_barrier=False,
        definition="",
        references=refs,
        security_definer_calls=(),
        grants=grants,
        owner=owner,
        owner_bypasses_rls=bypass or superuser,
        owner_is_superuser=superuser,
        direct_references=refs if direct is None else direct,
        column_grants=column_grants,
    )


def _rv(schema):
    from pgrls.verify import build_reachability

    return {
        (t.qualified_name, t.proofs[0].policy): (t.verdict, t.note or "")
        for t in build_reachability(schema).tables
    }


def test_reachability_owner_member_of_table_owner_is_leak() -> None:
    """Postgres's owner check is has_privs_of_role: a view owned by an
    INHERIT member of the table owner is owner-equivalent. Measured live:
    anon read every row through it. Requires the membership graph."""
    from pgrls.model import RoleMembership, Schema

    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),),
        views=(_rv_view("v", "tbl_admin", (("public", "t"),)),),
        role_memberships=(RoleMembership(member="tbl_admin", role="tbl_owner"),),
    )
    r = _rv(schema)
    assert r[("public.t", "public.v")][0] == "leak"
    assert "member of table owner tbl_owner" in r[("public.t", "public.v")][1]


def test_reachability_member_view_without_graph_is_unverified_not_silent() -> None:
    """Same shape, graph not captured (snapshot / hand-built): the answer
    turns on membership, so abstain loudly rather than stay silent."""
    from pgrls.model import Schema

    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),),
        views=(_rv_view("v", "tbl_admin", (("public", "t"),)),),
        role_memberships=None,
    )
    r = _rv(schema)
    assert r[("public.t", "public.v")][0] == "unverified"
    assert "membership graph not captured" in r[("public.t", "public.v")][1]


def test_reachability_unrelated_owner_with_graph_is_silent() -> None:
    """A plain third role that is NOT a member: RLS applies to it (measured: 0
    rows). With the graph captured this is decidable and must stay silent."""
    from pgrls.model import Schema

    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),),
        views=(_rv_view("v", "plain", (("public", "t"),)),),
        role_memberships=(),
    )
    assert _rv(schema) == {}


def test_reachability_chain_effective_user_is_nearest_definer_owner() -> None:
    """outer(off, owner A, anon SELECT) → inner(off, owner superuser, no anon
    grant) → T. Measured live: anon reads every row — T's RLS is evaluated as
    inner's owner. The collapsed `references` could not express this; the
    walk over `direct_references` names the chain."""
    from pgrls.model import Schema

    from pgrls.model import Grant

    outer = _rv_view("v_outer", "app_owner", (("public", "t"),), direct=(("public", "v_inner"),))
    # The live repro GRANTed the inner view to the outer owner; without that
    # the hop is a dead path (permission denied), which its own test pins.
    # `postgres` is a real superuser here, as in the live repro: a superuser
    # reads the base table with no grant, where a plain BYPASSRLS owner would
    # still need one (measured: `permission denied for table t`).
    inner = _rv_view("v_inner", "postgres", (("public", "t"),), superuser=True,
                     grants=(Grant(role="app_owner", privileges=("SELECT",)),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner), role_memberships=())
    r = _rv(schema)
    assert r[("public.t", "public.v_outer")][0] == "leak"
    note = r[("public.t", "public.v_outer")][1]
    assert "public.v_outer → public.v_inner (runs as postgres)" in note
    assert ("public.t", "public.v_inner") not in r  # inner is not anon-openable


def test_reachability_invoker_on_outer_over_definer_inner_still_leaks() -> None:
    """An invoker-ON outer view runs as the caller, but the invoker-OFF inner
    view beneath it still runs as ITS owner — the outer flag is not a shield.

    The caller's own grant on the inner view is load-bearing precisely because
    the outer view is invoker-ON: measured on PG16, anon without `SELECT` on
    `v_inner` gets `permission denied for view v_inner`, and with it reads
    every row. Asserting the leak on the un-granted shape was a false
    positive."""
    from pgrls.model import Schema

    outer = _rv_view("v_outer", "whoever", (("public", "t"),), invoker=True, direct=(("public", "v_inner"),))
    inner = _rv_view("v_inner", "tbl_owner", (("public", "t"),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner), role_memberships=())
    assert _rv(schema)[("public.t", "public.v_outer")][0] == "leak"

    denied = _rv_view("v_inner", "tbl_owner", (("public", "t"),), anon_grant=False)
    blocked = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, denied), role_memberships=())
    assert ("public.t", "public.v_outer") not in _rv(blocked)


def test_reachability_invoker_on_inner_resets_to_the_session_user() -> None:
    """outer(off, owner = table owner) → inner(ON) → T does NOT leak.

    `security_invoker = true` resets the effective user to the SESSION user;
    it does not inherit the enclosing definer view's execution user. Measured
    on PG16 three ways: definer(owner with BYPASSRLS) → invoker → table
    returned the policy-filtered row rather than every row; the same chain
    with the outer owned by the TABLE owner also returned the filtered row;
    and revoking the anonymous caller's own `SELECT` on the table made the
    read fail with `permission denied for table t`. Inheriting the outer
    owner here reported a leak the tool could not exhibit."""
    from pgrls.model import Grant, Schema

    outer = _rv_view("v_outer", "tbl_owner", (("public", "t"),), direct=(("public", "v_inner"),))
    inner = _rv_view("v_inner", "plain", (("public", "t"),), invoker=True,
                     grants=(Grant(role="tbl_owner", privileges=("SELECT",)),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner), role_memberships=())
    assert _rv(schema) == {}


def test_reachability_all_invoker_on_chain_is_silent() -> None:
    from pgrls.model import Schema

    outer = _rv_view("v_outer", "tbl_owner", (("public", "t"),), invoker=True, direct=(("public", "v_inner"),))
    inner = _rv_view("v_inner", "tbl_owner", (("public", "t"),), invoker=True, anon_grant=False)
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner), role_memberships=())
    assert _rv(schema) == {}


def test_reachability_pre_v26_view_falls_back_to_collapsed_references() -> None:
    """A pre-v26 snapshot has no direct_references; the walk uses the collapsed
    `references` — the single-hop behaviour — rather than finding nothing."""
    from pgrls.model import Schema

    v = _rv_view("v", "tbl_owner", (("public", "t"),), direct=())
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(v,), role_memberships=())
    assert _rv(schema)[("public.t", "public.v")][0] == "leak"


def test_against_snapshot_baseline_decides_reachability_so_role_widening_is_new() -> None:
    """The reported gap: base `TO authenticated USING (true)` (isolated only if
    reachability is decidable) → head `TO PUBLIC`. With the graph serialized,
    the snapshot base proves isolated and the widening is a NEW leak, not
    'pre-existing'."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Policy, Schema, Table
    from pgrls.verify import build_verification, diff_verifications

    def tbl(roles):
        return Table(
            schema="public", name="tag", rls_enabled=True, force_rls=True,
            columns=("id",), policies=(Policy(
                name="p", command="SELECT", permissive=True, roles=roles,
                using_sql="true", with_check_sql=None,
                using_ast=parse_expr("true"), with_check_ast=None,
            ),),
        )

    from pgrls.schema_sources import reparse_policy_asts

    base_live = Schema(tables=(tbl(("authenticated",)),), role_memberships=())
    # The --against side: a snapshot carries policy SQL, not ASTs; the CLI
    # re-parses them exactly like this before verifying.
    base = reparse_policy_asts(Schema.from_snapshot(base_live.to_snapshot()))
    assert base.role_memberships == ()
    head = Schema(tables=(tbl(("PUBLIC",)),), role_memberships=())
    delta = diff_verifications(
        build_verification(base, mode="anon"), build_verification(head, mode="anon")
    )
    assert [t.qualified_name for t in delta.new_leaks] == ["public.tag"]
    assert delta.preexisting_leaks == ()


def test_reachability_noinherit_member_is_not_owner_equivalent() -> None:
    """has_privs_of_role honours INHERIT: a NOINHERIT member of the table owner
    does not wield its privileges (measured: permission denied). Reporting a
    leak here was a false positive."""
    from pgrls.model import RoleMembership, Schema

    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),),
        views=(_rv_view("v", "tbl_admin", (("public", "t"),)),),
        role_memberships=(RoleMembership(member="tbl_admin", role="tbl_owner", inherit=False),),
    )
    assert _rv(schema) == {}


def test_reachability_broken_intermediate_grant_is_a_dead_path() -> None:
    """outer(app_owner) → inner(superuser) → t, but app_owner holds no SELECT
    on inner: Postgres says `permission denied for view inner` — no leak."""
    from pgrls.model import Schema

    outer = _rv_view("v_outer", "app_owner", (("public", "t"),), direct=(("public", "v_inner"),))
    inner = _rv_view("v_inner", "postgres", (("public", "t"),), bypass=True, anon_grant=False)
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner), role_memberships=())
    assert _rv(schema) == {}
    # …and with the grant in place it is a door again.
    from pgrls.model import Grant

    inner_granted = _rv_view("v_inner", "postgres", (("public", "t"),), superuser=True,
                             grants=(Grant(role="app_owner", privileges=("SELECT",)),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, inner_granted), role_memberships=())
    assert _rv(schema)[("public.t", "public.v_outer")][0] == "leak"


def test_reachability_view_granted_to_a_role_anon_inherits_is_a_door() -> None:
    from pgrls.model import Grant, RoleMembership, Schema

    v = _rv_view("v", "tbl_owner", (("public", "t"),), grants=(Grant(role="readers", privileges=("SELECT",)),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(v,),
                    role_memberships=(RoleMembership(member="anon", role="readers"),))
    assert _rv(schema)[("public.t", "public.v")][0] == "leak"


def test_reachability_column_level_grant_is_a_door() -> None:
    from pgrls.model import ColumnGrant, Schema

    v = _rv_view("v", "tbl_owner", (("public", "t"),), anon_grant=False,
                 column_grants=(ColumnGrant(role="anon", column="id", privileges=("SELECT",)),))
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(v,), role_memberships=())
    assert _rv(schema)[("public.t", "public.v")][0] == "leak"


def test_reachability_definer_view_launders_a_policy_granted_to_its_owner() -> None:
    """Owner `app_role` is not RLS-exempt, but `TO app_role USING (true)`
    grants it every row; the definer view hands them to anon (measured).

    A policy naming a role is not a privilege: measured on PG16 the same view
    returns every row while `app_role` holds `SELECT` on the table, and
    `permission denied for table t` the moment that grant is revoked."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    open_to_owner = Policy(name="svc", command="SELECT", permissive=True, roles=("app_role",),
                           using_sql="true", with_check_sql=None, using_ast=parse_expr("true"), with_check_ast=None)
    t = Table(schema="public", name="t", rls_enabled=True, force_rls=True, columns=("id",), owner="tbl_owner",
              policies=(open_to_owner,), grants=(Grant(role="app_role", privileges=("SELECT",)),))
    v = _rv_view("v", "app_role", (("public", "t"),))
    r = _rv(Schema(tables=(t,), views=(v,), role_memberships=()))
    assert r[("public.t", "public.v")][0] == "leak"
    assert "launders" in r[("public.t", "public.v")][1]

    ungranted = Table(schema="public", name="t", rls_enabled=True, force_rls=True, columns=("id",),
                      owner="tbl_owner", policies=(open_to_owner,))
    assert _rv(Schema(tables=(ungranted,), views=(v,), role_memberships=())) == {}


def test_reachability_inherited_ownership_hop_is_a_door() -> None:
    """A view whose owner HOLDS the inner view's owner's privileges reads it
    with no grant at all (measured: every row reached anon). Requiring an
    explicit grant on the hop called this a dead path and stayed silent on a
    real bypass."""
    import dataclasses

    from pgrls.model import RoleMembership, Schema

    del dataclasses
    outer = _rv_view("v_outer", "mid", (("public", "t"),), direct=(("public", "v_inner"),))
    inner = _rv_view("v_inner", "tbl_owner", (("public", "t"),), anon_grant=False)
    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),),
        views=(outer, inner),
        role_memberships=(RoleMembership(member="mid", role="tbl_owner"),),
    )
    assert _rv(schema)[("public.t", "public.v_outer")][0] == "leak"


def test_reachability_bypassrls_owner_still_needs_select_on_the_table() -> None:
    """BYPASSRLS escapes the POLICIES, not the privilege check: measured, a
    non-superuser BYPASSRLS view owner without SELECT on the base table gets
    `permission denied for table t`. A superuser owner needs no grant."""
    import dataclasses

    from pgrls.model import Grant, Schema

    t = _rv_table("t", "tbl_owner")
    v = _rv_view("v", "byp", (("public", "t"),), bypass=True)
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=())) == {}

    granted = dataclasses.replace(t, grants=(Grant(role="byp", privileges=("SELECT",)),))
    assert _rv(Schema(tables=(granted,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "leak"

    su = _rv_view("v", "root", (("public", "t"),), superuser=True)
    assert _rv(Schema(tables=(t,), views=(su,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "leak"


def test_reachability_view_over_a_matview_is_unverified_not_silent() -> None:
    """A matview holds rows captured at REFRESH time under the refreshing
    role's RLS context, which is not modeled — and a definer view over a
    superuser-refreshed one handed anon every row (measured). Abstain loudly
    instead of skipping the hop."""
    import dataclasses

    from pgrls.model import Schema

    outer = _rv_view("v", "root", (("public", "m"),), superuser=True)
    m = dataclasses.replace(
        _rv_view("m", "tbl_owner", (("public", "t"),), anon_grant=False),
        is_materialized=True,
    )
    schema = Schema(tables=(_rv_table("t", "tbl_owner"),), views=(outer, m), role_memberships=())
    verdict, note = _rv(schema)[("public.t", "public.v")]
    assert verdict == "unverified"
    assert "materialized view" in note


def test_reachability_partial_launder_over_a_partial_anon_leak_is_unverified() -> None:
    """The policies admit the view's owner only the rows anon already reads
    directly (measured: one row each way), so a second LEAK over-reports — the
    door is only as wide as the owner's grant."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    public_rows = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="is_public", with_check_sql=None,
        using_ast=parse_expr("is_public"), with_check_ast=None,
    )
    t = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        columns=("id", "is_public"), owner="tbl_owner", policies=(public_rows,),
        grants=(Grant(role="PUBLIC", privileges=("SELECT",)),),
    )
    v = _rv_view("v", "plain", (("public", "t"),))
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "unverified"


def test_reachability_pg_read_all_data_confers_select_on_the_base_table() -> None:
    """The predefined role `pg_read_all_data` confers SELECT on everything with
    no grant of its own (measured: revoking the direct grant and granting this
    role instead read the same rows through the same view). Missing it made the
    new base-table readability check turn a live bypass into total silence."""
    from pgrls.model import RoleMembership, Schema

    t = _rv_table("t", "tbl_owner")
    v = _rv_view("v", "byp", (("public", "t"),), bypass=True)
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=())) == {}
    reader = Schema(
        tables=(t,), views=(v,),
        role_memberships=(RoleMembership(member="byp", role="pg_read_all_data"),),
    )
    assert _rv(reader)[("public.t", "public.v")][0] == "leak"


def test_reachability_does_not_cede_when_anon_cannot_read_the_table() -> None:
    """`--mode anon` proves the PREDICATE admits rows; it never checks whether
    anon holds SELECT. `USING (true)` with no grant to anon is `permission
    denied` directly (measured) while the definer view returns every row, so
    ceding "the table already leaks everything" cleared the only real door."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    wide_open = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="true", with_check_sql=None,
        using_ast=parse_expr("true"), with_check_ast=None,
    )

    def table(grants):
        return Table(
            schema="public", name="t", rls_enabled=True, force_rls=False,
            columns=("id",), owner="tbl_owner", policies=(wide_open,), grants=grants,
        )

    v = _rv_view("v", "tbl_owner", (("public", "t"),))
    ungranted = Schema(tables=(table(()),), views=(v,), role_memberships=())
    assert _rv(ungranted)[("public.t", "public.v")][0] == "leak"

    # With anon able to read the table directly, the view really does add
    # nothing and the finding cedes to `verify --mode anon` as before.
    granted = Schema(
        tables=(table((Grant(role="anon", privileges=("SELECT",)),)),),
        views=(v,), role_memberships=(),
    )
    assert _rv(granted)[("public.t", "public.v")][0] == "isolated"


def test_reachability_matview_hop_walks_nested_views() -> None:
    """A matview whose query goes through another view names no table directly;
    enumerating only its direct table refs produced no verdict at all for the
    table underneath it."""
    import dataclasses

    from pgrls.model import Schema

    outer = _rv_view("v", "root", (("public", "m"),), superuser=True)
    m = dataclasses.replace(
        _rv_view("m", "tbl_owner", (("public", "mid"),), anon_grant=False),
        is_materialized=True,
    )
    mid = _rv_view("mid", "tbl_owner", (("public", "t"),), anon_grant=False)
    schema = Schema(
        tables=(_rv_table("t", "tbl_owner"),), views=(outer, m, mid),
        role_memberships=(),
    )
    verdict, note = _rv(schema)[("public.t", "public.v")]
    assert verdict == "unverified"
    assert "materialized view" in note


def test_anon_owner_equivalent_session_is_a_leak_regardless_of_the_predicate() -> None:
    """If the anon role holds the table owner's privileges and the table is not
    FORCE'd, Postgres never consults the policies — measured: a live anon login
    read every row while this mode reported PROVEN. FORCE and a NOINHERIT
    membership are the two controls that must stay isolated."""
    import dataclasses

    from pgrls.model import RoleMembership, Schema

    t = _rv_table("t", "tbl_owner")
    member = (RoleMembership(member="anon", role="tbl_owner"),)
    leaky = Schema(tables=(t,), role_memberships=member)
    assert _verdict(build_verification(leaky, mode="anon"), "public.t") == "leak"

    forced = Schema(
        tables=(dataclasses.replace(t, force_rls=True),), role_memberships=member
    )
    assert _verdict(build_verification(forced, mode="anon"), "public.t") == "isolated"

    noinherit = Schema(
        tables=(t,),
        role_memberships=(RoleMembership(member="anon", role="tbl_owner", inherit=False),),
    )
    assert _verdict(build_verification(noinherit, mode="anon"), "public.t") == "isolated"


def test_anon_exemption_applies_to_a_table_with_no_policies_at_all() -> None:
    """RLS on with no policies is default-deny for everyone EXCEPT an exempt
    role, which still reads the whole table — so the check runs ahead of the
    no-permissive-policy shortcut."""
    from pgrls.model import RoleMembership, Schema, Table

    t = Table(schema="public", name="t", rls_enabled=True, force_rls=False,
              columns=("id",), owner="tbl_owner", policies=())
    schema = Schema(
        tables=(t,), role_memberships=(RoleMembership(member="anon", role="tbl_owner"),)
    )
    assert _verdict(build_verification(schema, mode="anon"), "public.t") == "leak"


def test_reachability_column_only_grant_does_not_cede_to_anon_mode() -> None:
    """A column-level grant opens a view but does not make the direct read
    equivalent: measured, the secret column is `permission denied` directly
    while the definer view hands it over. Ceding on it cleared the only door."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import ColumnGrant, Grant, Policy, Schema, Table

    wide_open = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="true", with_check_sql=None,
        using_ast=parse_expr("true"), with_check_ast=None,
    )
    t = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        columns=("id", "secret"), owner="tbl_owner", policies=(wide_open,),
        column_grants=(ColumnGrant(role="anon", column="id", privileges=("SELECT",)),),
    )
    v = _rv_view("v", "byp", (("public", "t"),), bypass=True,
                 grants=(Grant(role="anon", privileges=("SELECT",)),))
    import dataclasses

    t_readable = dataclasses.replace(
        t, grants=(Grant(role="byp", privileges=("SELECT",)),)
    )
    assert _rv(Schema(tables=(t_readable,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "leak"


def test_reachability_anon_pg_read_all_data_opens_an_ungranted_view() -> None:
    """A view with no grants at all is still open to an anon role holding
    `pg_read_all_data` (measured: 2 rows through a view whose relacl is NULL),
    so anon-selectability cannot be decided from grants alone."""
    import dataclasses

    from pgrls.model import Grant, RoleMembership, Schema

    t = dataclasses.replace(
        _rv_table("t", "tbl_owner", force=True),
        grants=(Grant(role="byp", privileges=("SELECT",)),),
    )
    v = _rv_view("v", "byp", (("public", "t"),), bypass=True, anon_grant=False)
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=())) == {}
    reader = Schema(
        tables=(t,), views=(v,),
        role_memberships=(RoleMembership(member="anon", role="pg_read_all_data"),),
    )
    assert _rv(reader)[("public.t", "public.v")][0] == "leak"


def test_anon_superuser_role_is_exempt_even_without_the_bypassrls_attribute() -> None:
    """A superuser bypasses RLS through `rolsuper` whether or not it also
    carries BYPASSRLS — measured on PG16: a LOGIN SUPERUSER with
    `rolbypassrls = false` read every row of a FORCE'd table. Capturing only
    `rolbypassrls` roles missed it, and this mode proved isolation against a
    role Postgres never checks."""
    from pgrls.model import BypassRlsRole, Schema
    from pgrls.verify import build_verification

    schema = Schema(
        tables=(_rv_table("t", "tbl_owner", force=True),),
        bypassrls_roles=(
            BypassRlsRole(name="su_anon", superuser=True, can_login=True),
        ),
        role_memberships=(),
    )
    exempt = build_verification(schema, mode="anon", anon_roles={"su_anon"})
    assert [t.verdict for t in exempt.tables] == ["leak"]
    assert "exempt from this table's RLS" in (exempt.tables[0].note or "")

    # An ordinary anonymous role on the same schema is unaffected.
    plain = build_verification(schema, mode="anon", anon_roles={"anon"})
    assert [t.verdict for t in plain.tables] == ["isolated"]


def test_reachability_partial_launder_is_a_leak_when_anon_cannot_read_the_table() -> None:
    """The middle branch's premise — "the table already leaks some rows to
    anon directly" — is false when anon holds no privilege on the table. Then
    every row the door returns is one the direct read withholds. Measured on
    PG16: the direct read is `permission denied` while the definer view
    returns the policy-admitted row, so the view is the only way in."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    public_rows = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="is_public", with_check_sql=None,
        using_ast=parse_expr("is_public"), with_check_ast=None,
    )

    def table(grants):
        return Table(
            schema="public", name="t", rls_enabled=True, force_rls=True,
            columns=("id", "is_public"), owner="tbl_owner",
            policies=(public_rows,), grants=grants,
        )

    v = _rv_view("v", "plain", (("public", "t"),))
    # anon holds nothing on the table: the door is the only way in.
    only_door = Schema(
        tables=(table((Grant(role="plain", privileges=("SELECT",)),)),),
        views=(v,), role_memberships=(),
    )
    assert _rv(only_door)[("public.t", "public.v")][0] == "leak"

    # anon can read the table directly, so whether the view adds anything is
    # genuinely undecided — that is the case the branch was written for.
    both = Schema(
        tables=(table((
            Grant(role="plain", privileges=("SELECT",)),
            Grant(role="anon", privileges=("SELECT",)),
        )),),
        views=(v,), role_memberships=(),
    )
    assert _rv(both)[("public.t", "public.v")][0] == "unverified"


def test_summary_counts_one_table_behind_several_doors_once() -> None:
    """`reachability` emits one verdict per (view, table) door, so counting
    entries printed "1 RLS table: 0 proven isolated, 3 leaking"."""
    from pgrls.model import Schema
    from pgrls.verify import build_reachability

    t = _rv_table("t", "tbl_owner")
    views = tuple(
        _rv_view(f"v{i}", "tbl_owner", (("public", "t"),)) for i in range(1, 4)
    )
    v = build_reachability(Schema(tables=(t,), views=views, role_memberships=()))
    assert len(v.tables) == 3  # three doors
    assert v.summary == {"tables": 1, "isolated": 0, "leak": 1, "unverified": 0}


def test_reachability_does_not_cede_when_only_one_anon_session_reads_everything() -> None:
    """A `{}` witness means "every row in the FIRST session that leaked", not
    "in every session". `USING (auth.role() = 'anon')` is total for the
    Supabase anon-key caller and admits nothing to a JWT-less one — measured:
    a JWT-less anon read 0 rows directly and every row through a definer view
    owned by a superuser, while the cede reported PROVEN."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    anon_key_only = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="auth.role() = 'anon'", with_check_sql=None,
        using_ast=parse_expr("auth.role() = 'anon'"), with_check_ast=None,
    )
    t = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        columns=("id",), owner="tbl_owner", policies=(anon_key_only,),
        grants=(Grant(role="anon", privileges=("SELECT",)),),
    )
    v = _rv_view("v", "root", (("public", "t"),), superuser=True)
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "leak"

    # A predicate that IS total in every session still cedes.
    always = Policy(
        name="p", command="SELECT", permissive=True, roles=("PUBLIC",),
        using_sql="true", with_check_sql=None,
        using_ast=parse_expr("true"), with_check_ast=None,
    )
    wide = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        columns=("id",), owner="tbl_owner", policies=(always,),
        grants=(Grant(role="anon", privileges=("SELECT",)),),
    )
    assert _rv(Schema(tables=(wide,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "isolated"


def test_escalation_does_not_cede_when_anon_cannot_read_the_table() -> None:
    """`--mode anon` decides what the PREDICATE admits; it never checks
    privileges. Measured on PG16: `USING (true)` with no grant to anon is
    `permission denied` on a direct read while the anon-callable SECDEF
    function over it returned every row — the SEC042 threat exactly, and the
    cede cleared it."""
    schema = Schema(
        tables=(_anon_tbl("secret", "true", anon_grant=False),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak"


def test_escalation_secdef_execute_reaches_through_role_membership() -> None:
    """EXECUTE reaches through the role graph like every other anon check.
    Measured: a function granted only to `readers` with `GRANT readers TO
    anon` was callable by anon (`has_function_privilege` = t) and read every
    row, while a literal set intersection against {anon, PUBLIC} reported
    "No reachable escalation paths"."""
    from pgrls.model import RoleMembership

    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("SELECT * FROM secret", roles=("readers",)),
        ),
        role_memberships=(RoleMembership(member="anon", role="readers"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak"


def test_reachability_cede_composes_the_restrictive_floor() -> None:
    """Postgres ANDs every applicable RESTRICTIVE policy on top of the
    permissive one, so `USING (true)` under a restrictive tenant filter
    returns ONE row, not all of them. Measured: anon read 1 row directly and 2
    through a definer view over it, while reading the permissive policy alone
    said "already reads everything" and cleared the door."""
    from pgrls.ast_utils import parse_expr
    from pgrls.model import Grant, Policy, Schema, Table

    def pol(name, using, permissive):
        return Policy(
            name=name, command="SELECT", permissive=permissive, roles=("PUBLIC",),
            using_sql=using, with_check_sql=None,
            using_ast=parse_expr(using), with_check_ast=None,
        )

    t = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        columns=("id", "tenant_id"), owner="tbl_owner",
        policies=(pol("p_all", "true", True), pol("r_tenant", "tenant_id = 't1'", False)),
        grants=(Grant(role="anon", privileges=("SELECT",)),),
    )
    v = _rv_view("v", "root", (("public", "t"),), superuser=True)
    assert _rv(Schema(tables=(t,), views=(v,), role_memberships=()))[
        ("public.t", "public.v")
    ][0] == "leak"


# --- review pass 10: escalation reached only through has_privs_of_role, and the
# SECDEF laundering door. Both were live false clears (anon read 0 rows directly
# and every row through the function while every mode exited 0).


@requires_z3
def test_escalation_secdef_owner_is_inherit_member_of_table_owner() -> None:
    from pgrls.model import Grant

    # `_fn_exempt_for` always used has_privs_of_role, but the CANDIDATE gate
    # tested literal `f.owner in {table owners}` — so a function owned by an
    # INHERIT member of the table's owner was never even examined. Measured on
    # PG16 with `GRANT brlsowner TO bob2`: anon read 0 rows directly and 2
    # through a bob2-owned SECDEF over a brlsowner table.
    tbl = Table(
        schema="public", name="t", rls_enabled=True, force_rls=False,
        owner="brlsowner",
        policies=(_policy("tenant = current_setting('app.tenant', true)"),),
        grants=(Grant(role="anon", privileges=("SELECT",)),),
    )
    fn = SecdefFunction(
        qualified_name="public.leak_t", body="SELECT * FROM t", language="sql",
        execute_roles=("PUBLIC",), owner_bypasses_rls=False, owner="bob2",
    )
    schema = Schema(
        tables=(tbl,), security_definer_functions=(fn,),
        role_memberships=(_mem("bob2", "brlsowner"),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.qualified_name == "public.leak_t"
    assert t.verdict == "leak"
    assert t.note is not None and "public.t" in t.note

    # A NOINHERIT member is not owner-equivalent and must stay silent.
    noinh = Schema(
        tables=(tbl,), security_definer_functions=(fn,),
        role_memberships=(RoleMembership(member="bob2", role="brlsowner", inherit=False),),
    )
    assert build_verification(noinh, mode="escalation").tables == ()


@requires_z3
def test_escalation_secdef_launders_rows_the_table_grants_its_owner() -> None:
    from pgrls.model import Grant

    # The owner is NOT RLS-exempt, but the table's own policies grant it every
    # row under the anonymous auth context — so the definer body launders them,
    # exactly as a definer VIEW does in `--mode reachability`. Measured: anon
    # read 0 rows from the table directly and 2 through the function, while the
    # equivalent view was correctly reported LEAK.
    tbl = Table(
        schema="public", name="t2", rls_enabled=True, force_rls=False,
        owner="carol",
        policies=(
            _policy("tenant = current_setting('app.tenant', true)"),
            _policy("true", name="forapp", command="SELECT", roles=("alice",)),
        ),
        grants=(
            Grant(role="anon", privileges=("SELECT",)),
            Grant(role="alice", privileges=("SELECT",)),
        ),
    )
    fn = SecdefFunction(
        qualified_name="public.f2", body="SELECT * FROM t2", language="sql",
        execute_roles=("PUBLIC",), owner_bypasses_rls=False, owner="alice",
    )
    schema = Schema(
        tables=(tbl,), security_definer_functions=(fn,), role_memberships=(),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.qualified_name == "public.f2"
    assert t.verdict == "leak"
    assert t.note is not None and "launders" in t.note

    # Without the laundering policy the owner reaches nothing: stay silent.
    plain = Table(
        schema="public", name="t2", rls_enabled=True, force_rls=False,
        owner="carol",
        policies=(_policy("tenant = current_setting('app.tenant', true)"),),
        grants=(
            Grant(role="anon", privileges=("SELECT",)),
            Grant(role="alice", privileges=("SELECT",)),
        ),
    )
    quiet = Schema(
        tables=(plain,), security_definer_functions=(fn,), role_memberships=(),
    )
    assert build_verification(quiet, mode="escalation").tables == ()


@requires_z3
def test_escalation_undecided_laundering_door_is_unverified_not_silent() -> None:
    """Review pass 11. `_fn_launders` collapsed an UNDECIDED owner-read to "no
    door", so the function never became a candidate and the mode printed "No
    reachable escalation paths to verify."

    `build_reachability` reports the identical uncertainty; the mirror had
    copied its `leak` branch and dropped the `unverified` one below it.
    Measured on PG16 with `FORCE` on (which rules out the exempt half) and a
    policy the encoder cannot decide: anon got `permission denied` reading the
    table directly and read 2 rows through the alice-owned SECDEF, while
    `--mode escalation --strict` exited 0.
    """
    from pgrls.model import Grant

    tbl = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        owner="carol",
        # `current_user = 'alice'` is outside the decidable fragment, so the
        # owner's own anon verdict is `unverified` rather than leak/isolated.
        policies=(_policy("current_user = 'alice'", roles=("alice",)),),
        grants=(Grant(role="alice", privileges=("SELECT",)),),
    )
    fn = SecdefFunction(
        qualified_name="public.f", body="SELECT * FROM t", language="sql",
        execute_roles=("PUBLIC",), owner_bypasses_rls=False, owner="alice",
    )
    schema = Schema(
        tables=(tbl,), security_definer_functions=(fn,), role_memberships=(),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.qualified_name == "public.f"
    assert t.verdict == "unverified"
    # and the reason must describe the undecided DOOR, not an unseen READ
    assert t.note is not None and "cannot decide whether the body launders" in t.note


@requires_z3
def test_escalation_owner_without_select_on_the_table_stays_silent() -> None:
    """The complement: an owner that holds no privileges on the table makes the
    body raise `permission denied`, so there is no door and no finding. Guards
    the undecided branch above against becoming blanket noise."""
    from pgrls.model import Grant

    tbl = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        owner="carol",
        policies=(_policy("current_user = 'alice'", roles=("alice",)),),
        grants=(Grant(role="alice", privileges=("SELECT",)),),
    )
    fn = SecdefFunction(
        qualified_name="public.g", body="SELECT * FROM t", language="sql",
        execute_roles=("PUBLIC",), owner_bypasses_rls=False, owner="bob",
    )
    schema = Schema(
        tables=(tbl,), security_definer_functions=(fn,), role_memberships=(),
    )
    assert build_verification(schema, mode="escalation").tables == ()


# --- review pass 12 ---


def _wc_policy(name, command, using_sql, with_check_sql, *, parse_check=True):
    """A policy whose clause SQL is present but whose AST may be None — what an
    unparseable clause looks like after `parse_expr` returns None for it."""
    return Policy(
        name=name, command=command, permissive=True, roles=("app",),
        using_sql=using_sql,
        with_check_sql=with_check_sql,
        using_ast=_using_ast(using_sql) if using_sql else None,
        with_check_ast=(
            _using_ast(with_check_sql) if (with_check_sql and parse_check) else None
        ),
    )


@requires_z3
def test_write_mode_abstains_on_an_unparseable_with_check() -> None:
    """`parse_expr` returns None both for an ABSENT clause and for one pglast
    cannot parse, and the write path conflated them. pglast cannot parse several
    SQL/JSON forms PG17's `pg_get_expr` emits, and pgrls supports PG17.

    Measured on PG17: an unparseable `WITH CHECK` on a `FOR UPDATE` policy fell
    back to the SCOPED `USING`, and `--mode write --strict` reported PROVEN rc=0
    while a tenant-b session re-stamped a row for tenant a.
    """
    tbl = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        policies=(
            _wc_policy(
                "upd", "UPDATE",
                "tenant_id = current_setting('app.tenant_id', true)",
                "json_value(payload, '$.x' RETURNING text) IS NOT NULL",
                parse_check=False,
            ),
        ),
    )
    [t] = build_verification(Schema(tables=(tbl,)), mode="write").tables
    assert t.verdict == "unverified"

    # An ABSENT with_check still falls back to USING, as Postgres does.
    ok = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        policies=(
            _wc_policy(
                "upd", "UPDATE",
                "tenant_id = current_setting('app.tenant_id', true)", None,
            ),
        ),
    )
    [t2] = build_verification(Schema(tables=(ok,)), mode="write").tables
    assert t2.verdict == "isolated"


@requires_z3
def test_write_mode_does_not_skip_an_unparseable_insert_check() -> None:
    """A bare FOR INSERT (no WITH CHECK) is default-denied and rightly skipped.
    One whose clause EXISTS but did not parse must not be — measured on PG17,
    skipping it left the table PROVEN with zero proofs while anon inserted a
    foreign-tenant row through the dropped clause."""
    tbl = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        policies=(
            _wc_policy(
                "ins", "INSERT", None,
                "json_value(payload, '$.x' RETURNING text) IS NOT NULL",
                parse_check=False,
            ),
        ),
    )
    [t] = build_verification(Schema(tables=(tbl,)), mode="write").tables
    assert t.verdict == "unverified"

    bare = Table(
        schema="public", name="t", rls_enabled=True, force_rls=True,
        policies=(_wc_policy("ins", "INSERT", None, None),),
    )
    [b] = build_verification(Schema(tables=(bare,)), mode="write").tables
    assert b.verdict == "isolated" and b.proofs == ()


@requires_z3
def test_cross_tenant_declines_when_a_member_holds_the_owner_privileges() -> None:
    """`anon` refuses to reason about a predicate the session never reaches;
    cross-tenant and write must too. Measured on PG16 with `GRANT appowner TO tb`
    on a non-FORCE'd table: tenant-b read and overwrote tenant a's row while both
    modes reported PROVEN rc=0 and `--probe` said AGREE."""
    from pgrls.model import OwnerReachableMember

    tbl = Table(
        schema="public", name="docs", rls_enabled=True, force_rls=False,
        owner="appowner",
        policies=(
            _policy(
                "tenant_id = current_setting('app.tenant_id', true)",
                roles=("tb",),
            ),
        ),
    )
    schema = Schema(
        tables=(tbl,),
        owner_reachable_members=(
            OwnerReachableMember(
                member="tb", via_owners=("appowner",), member_can_login=True,
            ),
        ),
    )
    for mode in ("cross-tenant", "write"):
        [t] = build_verification(schema, mode=mode).tables
        assert t.verdict == "unverified", mode
        assert "owner appowner" in (t.note or "")

    # FORCE'd → the owner is itself RLS-scoped → no bypass, so still provable.
    forced = Schema(
        tables=(
            Table(
                schema="public", name="docs", rls_enabled=True, force_rls=True,
                owner="appowner", policies=tbl.policies,
            ),
        ),
        owner_reachable_members=schema.owner_reachable_members,
    )
    [f] = build_verification(forced, mode="cross-tenant").tables
    assert f.verdict == "isolated"


# --- policy applicability follows INHERIT memberships only ------------------
#
# Postgres applies a policy `TO R` to a session that holds R's privileges
# (`has_privs_of_role`: R itself, or a transitive member through INHERIT
# edges), not to every member. Measured on PG16 with
# `GRANT grp TO anon WITH INHERIT FALSE`: anon read 0 rows under a permissive
# `TO grp USING (true)` policy, and every row past a restrictive `TO grp`
# floor. Walking every edge made `verify` cede a definer view and a SECURITY
# DEFINER function as "anon already reads those rows directly" while anon read
# nothing directly and everything through the door.


def _grp_tbl(*, floor: str | None = None, perm_roles: tuple[str, ...] = ("grp",)) -> Table:
    from pgrls.model import Grant

    policies = [_policy("true", command="SELECT", roles=perm_roles)]
    if floor is not None:
        policies.append(
            _policy(floor, name="floor", permissive=False, command="SELECT", roles=("grp",))
        )
    return Table(
        schema="public",
        name="t",
        rls_enabled=True,
        force_rls=False,
        columns=("id", "tenant_id"),
        owner="tbl_owner",
        policies=tuple(policies),
        grants=(Grant(role="anon", privileges=("SELECT",)),),
    )


def _grp_edge(inherit: bool) -> tuple[RoleMembership, ...]:
    return (RoleMembership(member="anon", role="grp", inherit=inherit),)


@requires_z3
@pytest.mark.parametrize(("inherit", "expected"), [(True, "leak"), (False, "isolated")])
def test_anon_policy_to_a_group_applies_only_through_inherit(
    inherit: bool, expected: str
) -> None:
    schema = Schema(tables=(_grp_tbl(),), role_memberships=_grp_edge(inherit))
    assert _verdict(build_verification(schema, mode="anon"), "public.t") == expected


@requires_z3
@pytest.mark.parametrize(("inherit", "expected"), [(True, "isolated"), (False, "leak")])
def test_reachability_noinherit_policy_does_not_cede_the_view(
    inherit: bool, expected: str
) -> None:
    """INHERIT: anon reads every row directly, so the view adds nothing (ceded).
    NOINHERIT: the policy never applies to anon — the direct read is empty and
    the view is the only door. Ceding it here was the measured false clear."""
    schema = Schema(
        tables=(_grp_tbl(),),
        views=(_rv_view("v", "tbl_owner", (("public", "t"),)),),
        role_memberships=_grp_edge(inherit),
    )
    assert _rv(schema)[("public.t", "public.v")][0] == expected


@requires_z3
@pytest.mark.parametrize(("inherit", "expected"), [(True, "leak"), (False, "isolated")])
def test_reachability_noinherit_floor_does_not_narrow_the_direct_read(
    inherit: bool, expected: str
) -> None:
    """The floor side of the same rule. A restrictive `TO grp USING (false)`
    binds an INHERIT member (direct read empty → the view is a door) but not a
    NOINHERIT one, which reads every row directly under the `TO PUBLIC`
    policy — so the view adds nothing and is ceded to `--mode anon`."""
    schema = Schema(
        tables=(_grp_tbl(floor="false", perm_roles=("PUBLIC",)),),
        views=(_rv_view("v", "tbl_owner", (("public", "t"),)),),
        role_memberships=_grp_edge(inherit),
    )
    assert _rv(schema)[("public.t", "public.v")][0] == expected


@requires_z3
@pytest.mark.parametrize(("inherit", "expected"), [(True, "isolated"), (False, "leak")])
def test_escalation_noinherit_policy_does_not_cede_the_function(
    inherit: bool, expected: str
) -> None:
    schema = Schema(
        tables=(_grp_tbl(),),
        security_definer_functions=(_secdef("SELECT * FROM t"),),
        role_memberships=_grp_edge(inherit),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == expected


@requires_docker
@requires_z3
def test_policy_applicability_noinherit_matches_live_anon_session(
    pg_url: str, pg_conn: psycopg.Connection
) -> None:
    """Every verdict grounded in what a live anonymous session reads. The anon
    role is a NOINHERIT member of `noinh_grp` — through the role attribute, so
    the test runs on PG15 too, which has no per-grant INHERIT option — and so
    the `USING (true)` policy on `noinh_grp` never applies to it: the direct
    read is empty, while a definer view and a SECURITY DEFINER function over
    the table both return every row. Roles are cluster-wide; every one this
    test creates, it drops."""
    anon = {"noinh_anon"}
    with pg_conn.cursor() as cur:
        cur.execute("DROP ROLE IF EXISTS noinh_anon, noinh_grp, noinh_owner;")
        cur.execute(
            "CREATE ROLE noinh_anon NOLOGIN NOINHERIT;"
            "CREATE ROLE noinh_grp NOLOGIN;"
            "CREATE ROLE noinh_owner NOLOGIN;"
            "GRANT noinh_grp TO noinh_anon;"
        )
    try:
        with pg_conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE t (id int, tenant_id text);"
                "INSERT INTO t VALUES (1, 'a'), (2, 'b');"
                "ALTER TABLE t OWNER TO noinh_owner;"
                "ALTER TABLE t ENABLE ROW LEVEL SECURITY;"
                "CREATE POLICY p ON t FOR SELECT TO noinh_grp USING (true);"
                "GRANT SELECT ON t TO noinh_anon;"
                "CREATE VIEW v AS SELECT * FROM t;"
                "ALTER VIEW v OWNER TO noinh_owner;"
                "GRANT SELECT ON v TO noinh_anon;"
                "CREATE FUNCTION f() RETURNS SETOF t LANGUAGE sql SECURITY DEFINER "
                "  SET search_path = pg_catalog, pg_temp AS 'SELECT * FROM public.t';"
                "ALTER FUNCTION f() OWNER TO noinh_owner;"
            )
        observed = {}
        for label, query in (
            ("direct", "SELECT count(*) FROM t"),
            ("view", "SELECT count(*) FROM v"),
            ("function", "SELECT count(*) FROM f()"),
        ):
            with psycopg.connect(pg_url) as conn, conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE noinh_anon;")
                cur.execute(query)
                observed[label] = cur.fetchone()[0]
                conn.rollback()
        # The premise, measured: nothing directly, everything through each door.
        assert observed == {"direct": 0, "view": 2, "function": 2}, observed

        schema = introspect(pg_conn, schemas=["public"])
        v_anon = build_verification(schema, mode="anon", anon_roles=anon)
        assert _verdict(v_anon, "public.t") == "isolated"
        reach = build_verification(schema, mode="reachability", anon_roles=anon)
        assert [t.verdict for t in reach.tables] == ["leak"]
        [esc] = build_verification(schema, mode="escalation", anon_roles=anon).tables
        assert (esc.qualified_name, esc.verdict) == ("public.f", "leak")
    finally:
        with pg_conn.cursor() as cur:
            cur.execute("DROP FUNCTION IF EXISTS f(); DROP VIEW IF EXISTS v; DROP TABLE IF EXISTS t;")
            cur.execute("DROP ROLE IF EXISTS noinh_anon, noinh_grp, noinh_owner;")


# --- escalation: bodies whose effect a trace cannot bound ----------------------


@requires_z3
@pytest.mark.parametrize("body", [
    # Setting the claims or a tenant id changes what the policies of the read
    # that follows admit (measured: another user's row came back).
    "SET LOCAL request.jwt.claims = '{}'; SELECT * FROM secret",
    "SELECT set_config('request.jwt.claims', '{}', true); SELECT * FROM secret",
    "SELECT pg_catalog.set_config('app.tenant', 'b', true); SELECT * FROM secret",
    # Built-ins and operators that run code named elsewhere.
    "SELECT pg_catalog.ts_rewrite('a'::pg_catalog.tsquery, 'SELECT 1') FROM secret",
    "SELECT 1 OPERATOR(public.===) 2 FROM secret",
    "SELECT 1 OPERATOR(public.===) ANY (SELECT 1) FROM secret",
    "SELECT 1 OPERATOR(public.===) ALL (SELECT 1) FROM secret",
    "SELECT id FROM secret ORDER BY id USING OPERATOR(public.<<<)",
    # Statements that are not a query or DML.
    "DO $x$ BEGIN PERFORM 1; END $x$; SELECT * FROM secret",
])
def test_escalation_body_it_cannot_judge_is_not_ceded(body: str) -> None:
    """The read table already leaks every row to anon, so a traceable body
    exposes nothing new and is ceded (ISOLATED) — but not one whose effect
    the trace cannot bound."""
    ceded = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    assert [t.verdict for t in build_verification(ceded, mode="escalation").tables] == [
        "isolated"
    ]
    schema = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(_secdef(body),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", (body, t)


@requires_z3
@pytest.mark.parametrize("body", [
    "SELECT set_config('request.jwt.claims', '{}', true); SELECT * FROM secret",
    "SET LOCAL app.tenant = 'b'; SELECT * FROM secret",
])
def test_escalation_considers_an_ordinary_owner_that_sets_a_parameter(body: str) -> None:
    """An owner that is neither RLS-exempt nor granted rows under the anonymous
    context used to be no candidate at all — "no reachable escalation paths"
    — while the body, choosing the claims, read another user's rows."""
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef(body, bypass=False),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", t


@requires_z3
def test_escalation_names_a_function_set_clause_as_the_reason() -> None:
    """`ALTER FUNCTION … SET app.tenant = 'b'` makes the body run under a value
    it chose, though the body itself is a plain traced read."""
    from dataclasses import replace

    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            replace(_secdef("SELECT * FROM secret", bypass=False), config_gucs=("app.tenant",)),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", t
    assert "its own SET clause sets app.tenant" in t.note, t.note


@requires_z3
@pytest.mark.parametrize(("body", "lang"), [
    # Measured on PG15/16/17, each owned by a plain role: all three were
    # cleared as "no escalation path" while the body chose the claims.
    ("BEGIN PERFORM set_config('request.jwt.claims', '{}', true); "
     "RETURN (SELECT count(*) FROM secret); END", "plpgsql"),
    ("SELECT public.set_uid('x'); SELECT count(*) FROM secret", "sql"),
    ("CALL public.set_uid_proc('x'); SELECT count(*) FROM secret", "sql"),
    ("SELECT * FROM public.some_view", "sql"),
])
def test_escalation_considers_a_body_it_cannot_see_whoever_owns_it(body: str, lang: str) -> None:
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef(body, bypass=False, lang=lang),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", t


@requires_z3
def test_escalation_still_passes_over_a_plain_body_of_an_ordinary_owner() -> None:
    """Nothing unseen, no exemption, no rows granted to the owner: no finding."""
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef("SELECT * FROM secret", bypass=False),),
    )
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
@pytest.mark.parametrize(("body", "gucs"), [
    ("SELECT * FROM secret", ("statement_timeout",)),
    ("SELECT * FROM secret", ("work_mem", "enable_seqscan")),
    ("SET LOCAL statement_timeout = '5s'; SELECT * FROM secret", ()),
    ("SELECT set_config('lock_timeout', '1s', true); SELECT * FROM secret", ()),
])
def test_escalation_ignores_settings_that_cannot_change_rows(
    body: str, gucs: tuple[str, ...],
) -> None:
    """Measured: `SET statement_timeout = '5s'` on a plain-owner function made
    it UNVERIFIED, though a timeout cannot change what a policy admits."""
    from dataclasses import replace

    fn = replace(_secdef(body, bypass=False), config_gucs=gucs)
    schema = Schema(tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
                    security_definer_functions=(fn,))
    assert build_verification(schema, mode="escalation").tables == ()


@requires_z3
@pytest.mark.parametrize(("trigger", "finding"), [(True, False), (None, True), (False, True)])
def test_escalation_does_not_call_a_trigger_function(
    trigger: bool | None, finding: bool,
) -> None:
    """Measured: calling a trigger function fails ("trigger functions can only
    be called as triggers"), so EXECUTE on one opens nothing. An older
    snapshot that did not capture the flag is still analysed."""
    from dataclasses import replace

    fn = replace(_secdef("BEGIN RETURN NEW; END", lang="plpgsql"), trigger=trigger)
    schema = Schema(tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
                    security_definer_functions=(fn,))
    assert bool(build_verification(schema, mode="escalation").tables) is finding


@requires_z3
def test_escalation_does_not_read_uncaptured_set_clauses_as_none() -> None:
    from dataclasses import replace

    fn = replace(_secdef("SELECT * FROM secret", bypass=False), config_gucs=None)
    schema = Schema(tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
                    security_definer_functions=(fn,))
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified"
    assert "SET clauses were not captured" in t.note, t.note


@requires_z3
def test_escalation_reads_a_begin_atomic_body_that_ends_in_return() -> None:
    """Measured on PG16: `BEGIN ATOMIC … RETURN (SELECT …); END` was called an
    opaque body though every statement in it is plain SQL."""
    body = "BEGIN ATOMIC\n SELECT 1;\n RETURN ( SELECT count(*) AS count FROM public.secret);\nEND"
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(_secdef(body),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "leak", t


# --- iteration 5: schema-qualified built-in shadowing, dotted GUCs -----------


def _call(sql: str):
    return parse_sql(sql)[0].stmt.targetList[0].val


@pytest.mark.parametrize(("sql", "opaque"), [
    # A user function must not be trusted by its bare name.
    ("SELECT public.set_config('statement_timeout', '1s', true)", True),
    ("SELECT public.current_setting('x')", True),
    ("SELECT public.count(*)", True),
    # The genuine built-ins, unqualified or pg_catalog-qualified, are trusted.
    ("SELECT current_setting('x')", False),
    ("SELECT pg_catalog.current_setting('x')", False),
    ("SELECT count(*)", False),
    ("SELECT pg_catalog.set_config('statement_timeout', '1s', true)", False),
    # set_config of a non-inert setting is opaque even when genuine.
    ("SELECT set_config('app.tenant', 'x', true)", True),
    ("SELECT pg_catalog.set_config('request.jwt.claims', '{}', true)", True),
    # A schema-qualified known auth function stays trusted by its full name.
    ("SELECT auth.uid()", False),
    # PostgreSQL 18's additions are trusted only pg_catalog-qualified: on
    # 15–17 a bare call to one can only be a user function.
    ("SELECT casefold('A')", True),
    ("SELECT uuidv7()", True),
    ("SELECT pg_catalog.casefold('A')", False),
    ("SELECT pg_catalog.uuidv7()", False),
    ("SELECT public.casefold('A')", True),
    # A quoted name holding a dot is one identifier — a user function in the
    # search path, not the schema-qualified built-in or auth function.
    ('SELECT "pg_catalog.casefold"(\'A\')', True),
    ('SELECT "pg_catalog.count"(1)', True),
    ('SELECT "auth.uid"()', True),
    # A SQL keyword called by a quoted name is a user function: there is no
    # built-in `greatest` / `coalesce` / `trim` / `current_date`.
    ('SELECT "greatest"(1, 2)', True),
    ('SELECT "coalesce"(1, 2)', True),
    ('SELECT "trim"(\'a\')', True),
    # Unquoted, they never were calls by that name.
    ("SELECT trim('a')", False),
    # A three-part name's schema is its second part (Postgres refuses any
    # database but the current one).
    ("SELECT postgres.pg_catalog.lower('A')", False),
    ("SELECT postgres.public.lower('A')", True),
])
def test_opaque_call_trusts_builtins_only_when_unqualified_or_pg_catalog(
    sql: str, opaque: bool
) -> None:
    from pgrls.verify import DEFAULT_AUTH_FUNCTIONS, _opaque_call

    assert _opaque_call(_call(sql), DEFAULT_AUTH_FUNCTIONS) is opaque


@pytest.mark.parametrize(("name", "inert"), [
    ("statement_timeout", True),
    ("work_mem", True),
    ("enable_seqscan", True),
    ("log_statement", True),
    # A custom (dotted) GUC is never inert — a policy may read it.
    ("app.tenant", False),
    ("debug_app.tenant", False),
    ("log_ctx.user_id", False),
    ("enable_x.flag", False),
])
def test_is_inert_setting_never_treats_a_custom_guc_as_inert(name: str, inert: bool) -> None:
    from pgrls.verify import _is_inert_setting

    assert _is_inert_setting(name) is inert


@requires_z3
@pytest.mark.parametrize("body", [
    "SELECT public.current_setting('x') FROM secret",
    "SELECT public.set_config('app.tenant', 'x', true); SELECT * FROM secret",
])
def test_escalation_does_not_trust_a_user_schema_builtin_lookalike(body: str) -> None:
    """A user `public.set_config` / `public.current_setting` may read a table,
    so a body calling one is no longer treated as fully traced and ceded."""
    ceded = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(_secdef("SELECT * FROM secret"),),
    )
    assert [t.verdict for t in build_verification(ceded, mode="escalation").tables] == [
        "isolated"
    ]
    schema = Schema(
        tables=(_anon_tbl("secret", "true"),),
        security_definer_functions=(_secdef(body),),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", (body, t)


@requires_z3
def test_escalation_flags_a_function_that_sets_a_dotted_prefix_guc() -> None:
    """A `SET debug_app.tenant` clause must not be read as an inert `debug_*`
    setting — it is a custom GUC a policy reads."""
    from dataclasses import replace

    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            replace(_secdef("SELECT * FROM secret", bypass=False),
                    config_gucs=("debug_app.tenant",)),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified" and "debug_app.tenant" in t.note, t


@requires_z3
def test_escalation_neutral_head_for_an_unreadable_body_of_an_ordinary_owner() -> None:
    """A candidate only because its body cannot be read must not claim its
    owner reaches a table."""
    schema = Schema(
        tables=(_anon_tbl("secret", "tenant_id = auth.uid()"),),
        security_definer_functions=(
            _secdef("BEGIN RETURN 1; END", lang="plpgsql", bypass=False),
        ),
    )
    [t] = build_verification(schema, mode="escalation").tables
    assert t.verdict == "unverified", t
    assert "cannot fully read" in t.note and "whose owner reaches" not in t.note, t.note


@requires_z3
def test_against_a_pre_v27_baseline_still_reports_a_new_escalation_leak() -> None:
    """A pre-v27 baseline never captured `config_gucs`; reading that as "no
    SET clause" keeps the `--against` gate reporting a leak this change adds."""
    from dataclasses import replace

    from pgrls.verify import baseline_gucs_captured, diff_verifications

    tbl = _anon_tbl("secret", "tenant_id = auth.uid()")
    # Base: a plain SQL function, ordinary owner — no real escalation. A v26
    # snapshot left config_gucs uncaptured (None).
    base = Schema(tables=(tbl,), security_definer_functions=(
        replace(_secdef("SELECT * FROM secret", bypass=False), config_gucs=None),
    ))
    # Head: the same function now owned by a BYPASSRLS role — a real leak.
    head = Schema(tables=(tbl,), security_definer_functions=(
        _secdef("SELECT * FROM secret", bypass=True),
    ))
    head_v = build_verification(head, mode="escalation")

    raw = build_verification(base, mode="escalation")
    assert not diff_verifications(raw, head_v).new_leaks  # the escape: masked

    fixed, adjusted = baseline_gucs_captured(base)
    assert adjusted
    fixed_v = build_verification(fixed, mode="escalation")
    assert diff_verifications(fixed_v, head_v).new_leaks  # reported new


@requires_z3
@pytest.mark.parametrize("mode", ["cross-tenant", "write"])
def test_owner_reach_withholds_a_proof_but_keeps_a_leak(mode) -> None:
    # Granting the owner role to someone must not hide a leak the policies
    # themselves have; only an `isolated` depends on who the caller is.
    reach = _reach(("lowtrust", ("app_owner",)))
    leaky = _policy("tenant_id = auth.uid() OR id IS NOT NULL OR id IS NULL")
    tight = _policy("tenant_id = auth.uid()")
    for members in ((), reach):
        v = build_verification(
            Schema(
                tables=(
                    _owned("leaky", "app_owner", policies=(leaky,)),
                    _owned("tight", "app_owner", policies=(tight,)),
                    _owned("denied", "app_owner", policies=()),
                ),
                owner_reachable_members=members,
            ),
            mode=mode,
        )
        assert _verdict(v, "public.leaky") == "leak"
        expected = "unverified" if members else "isolated"
        assert _verdict(v, "public.tight") == expected
        assert _verdict(v, "public.denied") == expected


@requires_z3
@pytest.mark.parametrize("mode", ["cross-tenant", "write"])
def test_against_reports_a_leak_as_new_when_the_owner_was_already_reachable(
    mode, tmp_path, monkeypatch
) -> None:
    # The membership is in base and head alike; only the policy changed.
    import pgrls.cli as cli
    from pgrls.attest import snapshot_text
    from pgrls.config import Config

    def schema(sql: str) -> Schema:
        return Schema(
            tables=(_owned("docs", "app_owner", policies=(_policy(sql),)),),
            owner_reachable_members=_reach(("lowtrust", ("app_owner",))),
        )

    tight = schema("tenant_id = auth.uid()")
    leaky = schema("tenant_id = auth.uid() OR is_public")
    base = tmp_path / "base.json"
    base.write_text(snapshot_text(tight.to_snapshot()))
    for head, code, new in ((leaky, 1, ["public.docs"]), (tight, 0, [])):
        monkeypatch.setattr(
            cli, "_connect_and_introspect", lambda head=head, **_: (Config(), head)
        )
        result = CliRunner().invoke(
            main,
            ["verify", "--mode", mode, "--against", str(base), "--format", "json",
             "--strict"],
        )
        assert result.exit_code == code, result.output
        delta = json.loads(result.stdout)
        assert [t["table"] for t in delta["new_leaks"]] == new
        assert delta["preexisting_leaks"] == []
        assert delta["new_unverified"] == []  # withheld in the base too


# ---------------------------------------------------------------------------
# --mode anon-write
# ---------------------------------------------------------------------------


def _anon_write(*policies: Policy, **schema: object) -> Verification:
    return build_verification(
        Schema(
            tables=(_table("t", policies=policies),),
            role_memberships=(),
            **schema,  # type: ignore[arg-type]
        ),
        mode="anon-write",
    )


def _commands(v: Verification) -> dict[str, str]:
    """The table's verdict per command."""
    rank = ["isolated", "unverified", "leak"]
    out = {"INSERT": "isolated", "UPDATE": "isolated", "DELETE": "isolated"}
    for p in v.tables[0].proofs:
        assert p.command is not None
        out[p.command] = max(out[p.command], p.verdict, key=rank.index)
    return out


_OWN = "owner = auth.uid()"


@requires_z3
@pytest.mark.parametrize(
    ("policies", "expected"),
    [
        # Every expectation is what PG17 did for the same policies as `anon`.
        ([_policy(_OWN)], ""),
        ([_policy("true")], "INSERT UPDATE DELETE"),
        ([_policy(None, with_check="true")], "INSERT"),
        ([_policy(None, command="UPDATE", with_check="true")], ""),
        ([_policy(None, command="INSERT")], ""),
        ([_policy("auth.uid() IS NULL OR " + _OWN, command="DELETE")], "DELETE"),
        # The new row must pass too: an open USING alone changes nothing.
        ([_policy("true", command="UPDATE", with_check=_OWN)], ""),
        # ...but the two checks may come from two policies.
        (
            [
                _policy("true", name="a", command="UPDATE", with_check=_OWN),
                _policy(_OWN, name="b", command="UPDATE", with_check="true"),
            ],
            "UPDATE",
        ),
        # A restrictive policy narrows only the commands it is for, and with
        # no USING it leaves DELETE alone.
        (
            [_policy("true"), _policy("false", name="r", permissive=False)],
            "",
        ),
        (
            [
                _policy("true"),
                _policy(None, name="r", permissive=False, with_check="false"),
            ],
            "DELETE",
        ),
        (
            [
                _policy("true"),
                _policy("false", name="r", permissive=False, command="UPDATE"),
            ],
            "INSERT DELETE",
        ),
        (
            [
                _policy("true"),
                _policy("false", name="r", permissive=False, command="SELECT"),
            ],
            "INSERT UPDATE DELETE",
        ),
        # A read policy never makes a write possible.
        ([_policy("true", command="SELECT")], ""),
        # `authenticated` is not anonymous.
        ([_policy("true", roles=("authenticated",))], ""),
    ],
)
def test_anon_write_verdict_per_command(policies, expected) -> None:
    v = _anon_write(*policies)
    leaks = [c for c, verdict in _commands(v).items() if verdict == "leak"]
    assert leaks == expected.split()
    assert "unverified" not in _commands(v).values()
    assert v.has_leak == bool(expected)


@requires_z3
def test_anon_write_an_update_needs_one_session_to_pass_both_checks() -> None:
    # The anon-key session passes only USING, the JWT-less one only the check.
    v = _anon_write(
        _policy(
            "auth.role() = 'anon'", command="UPDATE", with_check="auth.role() IS NULL"
        )
    )
    assert _commands(v)["UPDATE"] == "isolated"


@requires_z3
def test_anon_write_an_update_needs_one_role_to_pass_both_checks() -> None:
    def update(role_b: str) -> Schema:
        return Schema(
            tables=(
                _table(
                    "t",
                    policies=(
                        _policy("true", name="a", command="UPDATE", with_check="false"),
                        _policy(
                            "false",
                            name="b",
                            command="UPDATE",
                            with_check="true",
                            roles=(role_b,),
                        ),
                    ),
                ),
            ),
            role_memberships=(),
        )

    roles = {"anon", "web_anon"}
    for role_b, verdict in (("web_anon", "isolated"), ("anon", "leak")):
        v = build_verification(update(role_b), mode="anon-write", anon_roles=roles)
        assert _commands(v)["UPDATE"] == verdict


@requires_z3
def test_anon_write_names_the_clause_it_could_not_decide() -> None:
    def reason(*policies: Policy) -> str:
        return render_text(_anon_write(*policies))

    opaque = "opaque_fn(owner)"
    floor = _policy("id > 0", name="r", permissive=False, command="DELETE")
    assert "USING outside the decidable fragment" in reason(
        _policy(opaque, command="DELETE"), floor
    )
    assert "WITH CHECK outside the decidable fragment" in reason(
        _policy(None, command="INSERT", with_check=opaque)
    )
    assert "restrictive policy predicate" in reason(
        _policy("true", command="DELETE"),
        _policy(opaque, name="r", permissive=False, command="DELETE"),
    )


@requires_z3
def test_anon_write_undecided_clauses_are_unverified_not_proven() -> None:
    opaque = "opaque_fn(owner)"
    assert _commands(_anon_write(_policy(opaque)))["DELETE"] == "unverified"
    # The other side is closed, so what the opaque one says does not matter.
    v = _anon_write(_policy(opaque, command="UPDATE", with_check=_OWN))
    assert _commands(v)["UPDATE"] == "isolated"
    # One policy leaks; the other is still not proven.
    v = _anon_write(
        _policy("true", name="a", command="DELETE"),
        _policy(opaque, name="b", command="DELETE"),
    )
    assert {p.policy: p.verdict for p in v.tables[0].proofs} == {
        "a": "leak",
        "b": "unverified",
    }
    # Present but unparsed is not absent.
    unparsed = replace(_policy("true", command="DELETE"), using_ast=None)
    assert _commands(_anon_write(unparsed))["DELETE"] == "unverified"
    floor = replace(_policy("false", name="r", permissive=False), using_ast=None)
    v = _anon_write(_policy("true", command="DELETE"), floor)
    assert _commands(v)["DELETE"] == "unverified"


@requires_z3
def test_anon_write_without_the_role_graph_does_not_guess() -> None:
    schema = Schema(
        tables=(_table("t", policies=(_policy("true", roles=("staff",)),)),),
        role_memberships=None,
    )
    [t] = build_verification(schema, mode="anon-write").tables
    assert t.verdict == "unverified"
    assert "role-membership graph" in (t.proofs[0].reason or "")


@requires_z3
@pytest.mark.parametrize("anon_roles", [None, {"anon", "web_anon"}])
@pytest.mark.parametrize(
    "policy",
    [
        _policy("opaque_fn(owner)", command="DELETE"),
        _policy("opaque_fn(owner)", command="DELETE", roles=("anon", "authenticated")),
        _policy("true", command="UPDATE", with_check="opaque_fn(owner)"),
    ],
)
def test_anon_write_blames_the_clause_when_the_policy_names_anon(
    policy, anon_roles
) -> None:
    # No role graph, but none is needed to see that `anon` is reached.
    schema = Schema(tables=(_table("t", policies=(policy,)),), role_memberships=None)
    v = build_verification(schema, mode="anon-write", anon_roles=anon_roles)
    [proof] = v.tables[0].proofs
    assert proof.verdict == "unverified"
    assert "outside the decidable fragment" in (proof.reason or "")


@requires_z3
def test_anon_write_a_reason_from_another_policy_names_it() -> None:
    v = _anon_write(
        _policy("true", name="a", command="UPDATE", with_check="false"),
        _policy("false", name="b", command="UPDATE", with_check="opaque_fn(owner)"),
    )
    assert {p.policy: p.reason for p in v.tables[0].proofs} == {
        "a": "policy b: WITH CHECK outside the decidable fragment",
        "b": "WITH CHECK outside the decidable fragment",
    }


@requires_z3
def test_anon_write_text_names_every_command_and_marks_insert_only() -> None:
    form = render_text(_anon_write(_policy(None, command="INSERT", with_check="true")))
    assert "any row can be anonymously inserted" in form
    assert "insert-only" in form
    everything = render_text(_anon_write(_policy("is_public")))
    for verb in ("inserted", "updated", "deleted"):
        assert f"a row with is_public=True can be anonymously {verb}" in everything
    assert "insert-only" not in everything
    assert "RLS default-denies writes" in render_text(_anon_write())
    assert "no anonymous write" in render_text(_anon_write(_policy(_OWN)))


@requires_z3
def test_anon_write_says_when_only_the_grant_is_missing() -> None:
    policy = _policy("true", command="DELETE")
    assert "no anonymous role holds the DELETE privilege" in render_text(
        _anon_write(policy)
    )
    granted = replace(
        _table("t", policies=(policy,)), grants=(Grant("anon", ("DELETE",)),)
    )
    schema = Schema(tables=(granted,), role_memberships=())
    assert "privilege" not in render_text(build_verification(schema, mode="anon-write"))


@requires_z3
def test_anon_write_an_exempt_role_leaks_every_command() -> None:
    owned = _owned("t", "app_owner", policies=(_policy(_OWN),))
    schema = Schema(
        tables=(owned,),
        role_memberships=(RoleMembership(member="anon", role="app_owner"),),
    )
    v = build_verification(schema, mode="anon-write")
    assert v.has_leak
    assert "inserted, updated or deleted" in render_text(v)
    base = _anon_write(_policy(_OWN))
    base = replace(base, tables=(replace(base.tables[0], qualified_name="public.t"),))
    assert len(diff_verifications(base, v).new_leaks) == 3


@requires_z3
def test_anon_write_json_and_sarif() -> None:
    v = _anon_write(
        _policy(None, name="ins", command="INSERT", with_check="true"),
        _policy("true", name="del", command="DELETE"),
    )
    [table] = json.loads(render_json(v))["tables"]
    assert [(p["command"], p["policy"], p["verdict"], p["witness_scope"])
            for p in table["policies"]] == [
        ("INSERT", "ins", "leak", "all_rows"),
        ("DELETE", "del", "leak", "all_rows"),
    ]
    [run] = json.loads(render_sarif(v))["runs"]
    [result] = run["results"]
    assert result["ruleId"] == "pgrls-anon-write-isolation"
    assert "inserted" in result["message"]["text"]
    assert "deleted" in result["message"]["text"]


@requires_z3
def test_anon_write_against_compares_each_command() -> None:
    # A known contact form must still fail once it lets anyone delete.
    insert = _policy(None, name="ins", command="INSERT", with_check="true")
    delete = _policy("true", name="del", command="DELETE")
    form, both = _anon_write(insert), _anon_write(insert, delete)
    delta = diff_verifications(form, both)
    assert [t.proofs[0].command for t in delta.new_leaks] == ["DELETE"]
    assert [t.proofs[0].command for t in delta.preexisting_leaks] == ["INSERT"]
    assert "public.t (INSERT)" in render_delta_text(delta)
    assert not diff_verifications(form, form).new_leaks
    assert diff_verifications(both, form).fixed_leaks == ("public.t (DELETE)",)


@requires_z3
def test_anon_write_leak_says_who_gets_it_through_and_how() -> None:
    v = _anon_write(
        _policy("o = 'old'", name="a", command="UPDATE", with_check="false"),
        _policy(
            "false", name="b", command="UPDATE",
            with_check="auth.role() = 'anon' AND o = 'new'", roles=("anon",),
        ),
    )
    paths = {p.policy: p.path for p in v.tables[0].proofs if p.verdict == "leak"}
    assert set(paths) == {"a", "b"}
    for path in paths.values():
        assert path is not None
        assert (path.role, path.anon_key) == ("anon", True)
        assert path.existing == ("a", {"o": "old"})
        assert path.new == ("b", {"o": "new"})
    [insert, _, delete] = _anon_write(_policy("true")).tables[0].proofs
    assert insert.path is not None and delete.path is not None
    assert (insert.path.existing, insert.path.new) == (None, ("p", {}))
    assert (delete.path.existing, delete.path.new) == (("p", {}), None)
    assert all(p.path is None for p in _anon_write(_policy(_OWN)).tables[0].proofs)


@requires_z3
@requires_docker
def test_anon_write_matches_what_postgres_does(pg_url: str) -> None:
    """Random policy sets: the verdict per command is what `anon` can do, and
    `--probe` sees the same."""
    rng = random.Random(7)
    clauses = [None, "true", "false", _OWN, "auth.uid() IS NULL", "o = 'pub'",
               "auth.uid() IS NULL OR " + _OWN]
    mismatches: list[str] = []
    with psycopg.connect(pg_url, autocommit=True) as conn:
        conn.execute("""
            DO $$ BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object
                THEN NULL; END $$;
            CREATE SCHEMA IF NOT EXISTS auth;
            GRANT USAGE ON SCHEMA auth TO PUBLIC;
            CREATE OR REPLACE FUNCTION auth.uid() RETURNS text LANGUAGE sql STABLE
                AS $$ SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '') $$;
            CREATE SCHEMA aw; GRANT USAGE ON SCHEMA aw TO anon;
        """)
        try:
            for n in range(60):
                name = f"t{n}"
                conn.execute(f"""
                    CREATE TABLE aw.{name} (owner text, o text);
                    ALTER TABLE aw.{name} ENABLE ROW LEVEL SECURITY;
                    ALTER TABLE aw.{name} FORCE ROW LEVEL SECURITY;
                    GRANT ALL ON aw.{name} TO anon;
                """)
                for i in range(rng.randint(1, 4)):
                    command = rng.choice(["ALL", "INSERT", "UPDATE", "DELETE", "SELECT"])
                    kind = rng.choice(["PERMISSIVE"] * 3 + ["RESTRICTIVE"])
                    using = None if command == "INSERT" else rng.choice(clauses)
                    check = (
                        None if command in ("SELECT", "DELETE") else rng.choice(clauses)
                    )
                    conn.execute(
                        f"CREATE POLICY p{i} ON aw.{name} AS {kind} FOR {command}"
                        + (f" USING ({using})" if using else "")
                        + (f" WITH CHECK ({check})" if check else "")
                    )
            schema = introspect(conn, schemas=["aw"])
            v = build_verification(schema, mode="anon-write")
            with psycopg.connect(pg_url) as probe_conn:
                probe = run_probe(probe_conn, schema, v, mode="anon-write")
            assert {(r.static_verdict, r.agreement) for r in probe.results} == {
                ("leak", "leak_confirmed"),
                ("isolated", "agree"),
                ("isolated", "skipped"),  # no permissive write policy
            }
            for t in v.tables:
                proven = {
                    c: _commands(replace(v, tables=(t,)))[c]
                    for c in ("INSERT", "UPDATE", "DELETE")
                }
                table = t.qualified_name
                rows = "('x','pub'), ('x','y'), (NULL,NULL)"
                did = dict.fromkeys(proven, False)
                statements = (
                    [("INSERT", f"INSERT INTO {table} VALUES {row}")
                     for row in ("('x','pub')", "('x','y')", "(NULL,NULL)")]
                    + [("UPDATE", f"UPDATE {table} SET owner = 'x', o = {o}")
                       for o in ("'pub'", "'y'")]
                    + [("DELETE", f"DELETE FROM {table}")]
                )
                for command, statement in statements:
                    with conn.transaction(force_rollback=True):
                        conn.execute(f"INSERT INTO {table} VALUES {rows}")
                        conn.execute("SET LOCAL ROLE anon")
                        try:
                            with conn.transaction():
                                did[command] |= conn.execute(statement).rowcount > 0
                        except psycopg.errors.InsufficientPrivilege:
                            pass
                expected = {c: "leak" if d else "isolated" for c, d in did.items()}
                if proven != expected:
                    mismatches.append(f"{table}: proven {proven}, did {expected}")
            assert len(v.tables) == 60
        finally:
            conn.execute("DROP SCHEMA aw CASCADE")
    assert not mismatches, "\n".join(mismatches)
    seen = {c for t in v.tables for c, r in _commands(replace(v, tables=(t,))).items()
            if r == "leak"}
    assert seen == {"INSERT", "UPDATE", "DELETE"}  # not vacuous
