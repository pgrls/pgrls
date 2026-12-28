"""Adjudicated precision corpus — the labeled cases.

Every :class:`Case` is a small, self-contained schema applied to a fresh
``public`` schema (see :mod:`corpus.harness`). ``expect`` is the COMPLETE
set of rule IDs that should fire; for a *negative* case it is empty.

Authoring discipline
--------------------
Cases start from a **clean gold-standard base** — RLS enabled and forced,
the policy predicate wrapped in ``(SELECT …)`` (so PERF001 stays quiet,
matching ``pgrls generate`` output), the filter column ``NOT NULL`` and
indexed, a restrictive floor so the table isn't all-permissive (SEC007),
and grants to a concrete role, never ``PUBLIC`` (SEC003) — then perturb
**one** thing:

* **Positive** cases introduce exactly one violation; ``expect`` lists
  every rule that legitimately fires (usually one).
* **Negative** cases introduce an *adversarial near-miss* — a shape that
  looks like a violation but is safe (lifted from the rules' documented
  blind spots and the unit suite's ``does_not_fire`` cases) — and must
  stay silent. These are where false positives surface.
* ``known_fp`` records a firing adjudicated as a real false positive but
  not yet fixed. It still counts as an FP in the published numbers; it
  just doesn't fail the regression test. Empty unless a documented bug
  exists.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class Case:
    name: str
    kind: Literal["positive", "negative"]
    expect: frozenset[str]
    sql: str
    note: str
    known_fp: frozenset[str] = field(default=frozenset())
    schemas: tuple[str, ...] = ("public",)


# Wrapped, index-friendly session predicates. The `(SELECT …)` wrapper is
# what `pgrls generate` emits and what keeps PERF001 quiet.
_TENANT_PRED = "tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid)"
_OWNER_PRED = "owner_id = (SELECT auth.uid())"


def _clean_tenant(table: str, *, pred: str = _TENANT_PRED, floor: bool = True) -> str:
    """A gold-standard tenant-isolation table that lints clean."""
    parts = [
        f"CREATE TABLE public.{table} "
        f"(id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text);",
        f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;",
        f"CREATE POLICY {table}_iso ON public.{table} "
        f"FOR ALL TO authenticated USING ({pred}) WITH CHECK ({pred});",
    ]
    if floor:
        parts.append(
            f"CREATE POLICY {table}_floor ON public.{table} AS RESTRICTIVE "
            f"FOR ALL TO authenticated USING ({_TENANT_PRED}) WITH CHECK ({_TENANT_PRED});"
        )
    parts.append(f"CREATE INDEX ON public.{table} (tenant_id);")
    return "\n".join(parts)


def _clean_owner(table: str, *, pred: str = _OWNER_PRED, floor: bool = True) -> str:
    """A gold-standard per-user (row-owner) table that lints clean."""
    parts = [
        f"CREATE TABLE public.{table} "
        f"(id uuid PRIMARY KEY, owner_id uuid NOT NULL, shared bool NOT NULL DEFAULT false);",
        f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;",
        f"CREATE POLICY {table}_own ON public.{table} "
        f"FOR ALL TO authenticated USING ({pred}) WITH CHECK ({pred});",
    ]
    if floor:
        parts.append(
            f"CREATE POLICY {table}_floor ON public.{table} AS RESTRICTIVE "
            f"FOR ALL TO authenticated USING ({_OWNER_PRED}) WITH CHECK ({_OWNER_PRED});"
        )
    parts.append(f"CREATE INDEX ON public.{table} (owner_id);")
    return "\n".join(parts)


def _soft_delete_floor(
    table: str,
    *policies: str,
    column: str = "",
    floor_for: str = "ALL",
    partition_by: str = "",
) -> str:
    """A tenant table with the given policies and a restrictive floor that is
    not about tenants (`deleted_at IS NULL`).

    `_clean_tenant`'s own floor would block a cross-tenant leak, so a case
    built on it cannot show one. Here a policy that admits too much really
    does, and SEC007 still stays quiet.

    `column` adds column definitions and indexes the first one; `floor_for`
    narrows the floor to one command."""
    return "\n".join([
        f"CREATE TABLE public.{table} (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, "
        "owner_role name NOT NULL DEFAULT 'nobody', "
        "slug text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'draft', "
        "is_public bool NOT NULL DEFAULT false, settings jsonb, deleted_at timestamptz"
        f"{', ' + column if column else ''})"
        f"{' PARTITION BY ' + partition_by if partition_by else ''};",
        f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;",
        *(
            f"CREATE POLICY {table}_p{i} ON public.{table} {policy};"
            for i, policy in enumerate(policies)
        ),
        f"CREATE POLICY {table}_floor ON public.{table} AS RESTRICTIVE "
        f"FOR {floor_for} TO authenticated USING (deleted_at IS NULL);",
        *(
            f"CREATE INDEX ON public.{table} ({indexed});"
            for indexed in (
                "tenant_id", "owner_role", "slug", "status",
                "is_public", "settings", "deleted_at", *column.split()[:1],
            )
        ),
    ])


_TENANT_ALL = f"FOR ALL TO authenticated USING ({_TENANT_PRED})"
_MEMBER_ALL = (
    "FOR ALL TO authenticated USING (tenant_id IN (SELECT m.tenant_id "
    "FROM public.members m WHERE m.user_id = (SELECT auth.uid())))"
)


def _all_slugs(options: str, *, body: str = "SELECT slug FROM public.pages") -> str:
    """A function over `pages` that only `authenticated` may call. With
    SECURITY DEFINER it runs as the corpus superuser, whom RLS does not bind."""
    return f"""
CREATE FUNCTION public.all_slugs() RETURNS SETOF text LANGUAGE sql STABLE
    {options} AS $$ {body} $$;
REVOKE EXECUTE ON FUNCTION public.all_slugs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.all_slugs() TO authenticated;
"""


_DEFINER = "SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp"
_NOTICE = """
CREATE FUNCTION public.is_probe(v text) RETURNS bool LANGUAGE plpgsql STABLE
    COST 0.0001 {} AS $$ BEGIN RAISE NOTICE 'saw %', v; RETURN true; END $$;
"""
_FN_VIEW = (
    "CREATE VIEW public.slugs WITH (security_invoker = true, security_barrier = true) "
    "AS SELECT s AS slug FROM public.all_slugs() AS s;"
)
# The helper `pgrls generate --strict-binding` scaffolds, in short.
_REQUIRE_TENANT = """
CREATE FUNCTION public.require_tenant() RETURNS uuid LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF coalesce(current_setting('app.tenant_id', true), '') = '' THEN
        RAISE EXCEPTION 'no tenant set';
    END IF;
    RETURN current_setting('app.tenant_id', true)::uuid;
END $$;
"""
_STRICT_ALL = (
    "FOR ALL TO authenticated USING (tenant_id = (SELECT public.require_tenant()))"
)


# Roles outlive the per-case schema reset, so the harness drops these two.
_BYPASS = "CREATE ROLE case_bypass NOLOGIN BYPASSRLS;\n"
_WORKER = "CREATE ROLE case_worker NOLOGIN;\n"
_OWNED = (
    _WORKER
    + _soft_delete_floor("pages", _TENANT_ALL)
    + """
GRANT USAGE ON SCHEMA public TO app_owner;
ALTER TABLE public.pages OWNER TO app_owner;
GRANT app_owner TO case_worker;
"""
)
_PARTITION = (
    "CREATE TABLE public.pages_0 PARTITION OF public.pages "
    "FOR VALUES WITH (MODULUS 1, REMAINDER 0);\n"
)
_REPORT_INSERT = "FOR INSERT TO anon WITH CHECK (status = 'new')"


def _storage_objects(floor: str) -> str:
    """Supabase's `storage.objects`, cut down. Any signed-in user may read the
    files under `shared/`."""
    return f"""
CREATE SCHEMA storage;
CREATE TABLE storage.objects (id uuid PRIMARY KEY, bucket_id text NOT NULL, name text NOT NULL);
CREATE INDEX ON storage.objects (bucket_id);
CREATE INDEX ON storage.objects (name);
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.objects FORCE ROW LEVEL SECURITY;
CREATE POLICY shared_files ON storage.objects FOR ALL TO authenticated
    USING (name LIKE 'shared/%');
CREATE POLICY floor ON storage.objects AS RESTRICTIVE FOR ALL TO authenticated
    USING ({floor});
"""


def _foreign_customers(grantee: str) -> str:
    return f"""
CREATE EXTENSION IF NOT EXISTS file_fdw;
CREATE SERVER case_files FOREIGN DATA WRAPPER file_fdw;
CREATE FOREIGN TABLE public.customers (name text) SERVER case_files
    OPTIONS (program 'echo ada');
GRANT SELECT ON public.customers TO {grantee};
"""


CASES: list[Case] = [
    # ============================ negatives ============================
    # Clean gold-standard shapes and adversarial near-misses. Every one
    # must lint silent; anything that fires is a false positive.
    Case(
        name="goldstandard-tenant",
        kind="negative",
        expect=frozenset(),
        note="Canonical `pgrls generate` tenant output — the headline "
        "clean case.",
        sql=_clean_tenant("posts"),
    ),
    Case(
        name="goldstandard-owner",
        kind="negative",
        expect=frozenset(),
        note="Canonical row-owner output: `owner_id = (SELECT auth.uid())` "
        "+ restrictive floor.",
        sql=_clean_owner("docs"),
    ),
    Case(
        name="sec004-coalesce-wrapper-safe",
        kind="negative",
        expect=frozenset(),
        note="auth.uid() inside coalesce() to a sentinel uuid — not an "
        "`IS NULL` disjunct, and anonymous maps to a uuid no row owns. "
        "SEC004's documented blind spot; must stay silent.",
        sql=_clean_owner(
            "notes",
            pred="coalesce((SELECT auth.uid()), "
            "'00000000-0000-0000-0000-000000000000'::uuid) = owner_id",
        ),
    ),
    Case(
        name="sec004-is-null-under-and-safe",
        kind="negative",
        expect=frozenset(),
        note="`IS NULL` gated by AND is not a standalone anonymous hole — "
        "the AND still requires the real check (here: only rows owned by a "
        "session-configured public owner are anon-visible). flatten_or must "
        "not descend through AND. Both branches filter the indexed owner_id "
        "against wrapped session reads (no literal, no extra column), so it "
        "stays clean.",
        sql=_clean_owner(
            "memos",
            pred="owner_id = (SELECT auth.uid()) OR "
            "(owner_id = (SELECT current_setting('app.public_owner', true)::uuid) "
            "AND (SELECT auth.uid()) IS NULL)",
        ),
    ),
    Case(
        name="sec004-is-null-in-subquery-safe",
        kind="negative",
        expect=frozenset(),
        note="`IS NULL` buried inside a SubLink (EXISTS) is not a "
        "top-level disjunct; SEC004 must not descend into subqueries.",
        sql=_clean_owner(
            "shares",
            pred="owner_id = (SELECT auth.uid()) OR EXISTS "
            "(SELECT 1 FROM public.shares s2 WHERE s2.id = shares.id "
            "AND (SELECT auth.uid()) IS NULL)",
        ),
    ),
    Case(
        name="sec004-is-not-null-safe",
        kind="negative",
        expect=frozenset(),
        note="`IS NOT NULL` is the correct guard, the inverse of the "
        "vuln. Must not fire SEC004.",
        sql=_clean_owner(
            "files",
            pred="(SELECT auth.uid()) IS NOT NULL AND owner_id = (SELECT auth.uid())",
        ),
    ),
    # (The intentional-public-data FP guard — a constant / bool carve-out
    # that is satisfiable-but-not-valid under anon, so SEC038 must stay
    # silent — is exercised by the unit suite (test_sec038_clean_on_narrow
    # _public_carveout / _shared_bool_carveout) and the encoder suite
    # (test_anon_clean_on_narrow_public_carveout / _shared_bool_carveout).
    # It is omitted from the corpus because every such carve-out shape on
    # the gold-standard table co-fires an orthogonal rule — SEC021 on a
    # literal-vs-identity-column compare, PERF003 on an unindexed bool
    # discriminator — which would obscure the SEC038-stays-clean signal the
    # corpus negative is meant to isolate. The existing negatives below
    # already prove SEC038 stays silent on real safe shapes.)
    Case(
        name="postgrest-grant-but-rls-scoped",
        kind="negative",
        expect=frozenset(),
        note="The normal Supabase shape: a gold-standard tenant table that is "
        "ALSO granted SELECT to `authenticated`. SEC049 sees the low-trust "
        "grant and the exposed `public` schema, but the real tenant policy "
        "filters rows, so it must stay silent — firing here would flood every "
        "RLS-gated Supabase project.",
        sql=_clean_tenant("psql_scoped")
        + "\nGRANT SELECT ON public.psql_scoped TO authenticated;",
    ),
    Case(
        name="postgrest-column-grant-rls-scoped",
        kind="negative",
        expect=frozenset(),
        note="As above but a column-level GRANT SELECT (body) to "
        "`authenticated`. The real policy still filters rows, so SEC049 stays "
        "silent on the column-grant path too (the grant exposes a column, not "
        "unscoped rows).",
        sql=_clean_tenant("psql_colscoped")
        + "\nGRANT SELECT (body) ON public.psql_colscoped TO authenticated;",
    ),
    # ============================ positives ============================
    Case(
        name="sec001-no-rls",
        kind="positive",
        expect=frozenset({"SEC001"}),
        note="Plain table, row security never enabled.",
        sql="CREATE TABLE public.audit (id uuid PRIMARY KEY, msg text NOT NULL);",
    ),
    Case(
        name="sec002-rls-not-forced",
        kind="positive",
        expect=frozenset({"SEC002"}),
        note="RLS enabled but not FORCEd — the table owner bypasses every "
        "policy. Otherwise gold-standard.",
        sql=_clean_tenant("ledger").replace(
            "ALTER TABLE public.ledger FORCE ROW LEVEL SECURITY;\n", ""
        ),
    ),
    Case(
        name="sec003-policy-to-public",
        kind="positive",
        expect=frozenset({"SEC003"}),
        note="Permissive policy granted to PUBLIC — applies to every role "
        "including anonymous.",
        sql=_clean_tenant("orders").replace("TO authenticated", "TO PUBLIC"),
    ),
    Case(
        name="sec004-inverted-auth",
        kind="positive",
        expect=frozenset({"SEC004", "SEC038"}),
        note="Lovable CVE shape: `(SELECT current_setting()) IS NULL OR …` "
        "top-level disjunct. Wrapped so PERF001 stays quiet; SEC004 still "
        "fires (it descends into the SubLink). SEC038 (semantic, Z3-backed) "
        "co-fires here — under anon the current_setting is NULL, so the IS "
        "NULL disjunct is TRUE for every row (anon-valid). Two independent "
        "detectors agreeing on the same catastrophic leak.",
        sql=_clean_owner(
            "accounts",
            pred="(SELECT current_setting('app.user_id', true))::uuid IS NULL "
            "OR owner_id = (SELECT auth.uid())",
        ),
    ),
    Case(
        name="sec038-not-wrapped-auth",
        kind="positive",
        expect=frozenset({"SEC038"}),
        note="Semantic-only anon-read: `NOT ((SELECT auth.uid()) IS NOT "
        "NULL)` is `auth.uid() IS NULL` — but SEC004's literal "
        "`auth() IS NULL` matcher misses the NOT-wrapped form (verified: "
        "SEC004 stays silent here, SEC038 fires). Under anon the disjunct "
        "is TRUE for every row → anon-valid → SEC038 fires. The headline "
        "value of the semantic check; the second disjunct is the real owner "
        "check (no literal) so SEC021 stays quiet and SEC038 is the only "
        "finding. (The `::bool`-cast variant is covered by the unit + "
        "encoder suites, where the predicate is parsed directly; Postgres "
        "elides the redundant `::bool` on a round-trip, collapsing it to "
        "the plain `IS NULL` shape SEC004 already catches.)",
        sql=_clean_owner(
            "vaults",
            pred="NOT ((SELECT auth.uid()) IS NOT NULL) "
            "OR owner_id = (SELECT auth.uid())",
        ),
    ),
    Case(
        # Re-adjudicated (was a stale `positive` expecting SEC006). An
        # UPDATE policy with USING only and no WITH CHECK LOOKS like a
        # missing-write-check hole, but Postgres reuses the USING expression
        # as the implicit WITH CHECK on UPDATE, so the written row must still
        # satisfy `tenant_id = <session>`; the restrictive floor's WITH CHECK
        # reinforces it. Verified on live PG16: a cross-tenant UPDATE is
        # rejected ("new row violates row-level security policy"). This is the
        # documented reused-USING shape SEC006 must NOT flag — the FP closed
        # in the SEC006 false-positive fixes — so it belongs here as the
        # adversarial near-miss, not as a positive.
        name="sec006-update-using-reused-as-check",
        kind="negative",
        expect=frozenset(),
        note="UPDATE policy with USING only, no WITH CHECK. Safe: Postgres "
        "reuses the USING as the implicit WITH CHECK on UPDATE (write side "
        "closed), reinforced by the restrictive floor. SEC006 must NOT fire.",
        sql="""
CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, amount int);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY inv_sel ON public.invoices FOR SELECT TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY inv_upd ON public.invoices FOR UPDATE TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY inv_floor ON public.invoices AS RESTRICTIVE FOR ALL TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE INDEX ON public.invoices (tenant_id);
""",
    ),
    Case(
        # The GENUINE SEC006 hole (replaces the positive coverage the
        # re-adjudicated case above used to provide): a permissive INSERT
        # policy with no WITH CHECK. INSERT carries no USING for Postgres to
        # reuse, so the missing WITH CHECK leaves the policy's write side
        # unconstrained — exactly the open shape SEC006 flags. Verified on
        # live PG16 that this fires SEC006 and nothing else.
        name="sec006-insert-no-with-check",
        kind="positive",
        expect=frozenset({"SEC006"}),
        note="Permissive INSERT policy with no WITH CHECK — INSERT has no "
        "USING to reuse, so the missing write check is the genuine open "
        "shape SEC006 flags (the inverse of the reused-USING UPDATE above).",
        sql="""
CREATE TABLE public.orders (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;
CREATE POLICY orders_sel ON public.orders FOR SELECT TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY orders_ins ON public.orders FOR INSERT TO authenticated;
CREATE POLICY orders_floor ON public.orders AS RESTRICTIVE FOR ALL TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE INDEX ON public.orders (tenant_id);
""",
    ),
    Case(
        name="perf001-unwrapped-current-setting",
        kind="positive",
        expect=frozenset({"PERF001"}),
        note="Discriminator predicate calls current_setting() unwrapped — "
        "evaluated per row. Otherwise gold-standard.",
        sql=_clean_tenant(
            "events",
            pred="tenant_id = current_setting('app.tenant_id', true)::uuid",
        ).replace(
            # also unwrap the floor so PERF001 is the only finding and the
            # floor doesn't double as a second clean predicate
            "USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid)) "
            "WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))",
            "USING (tenant_id = current_setting('app.tenant_id', true)::uuid) "
            "WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid)",
        ),
    ),
    Case(
        name="perf003-no-index",
        kind="positive",
        expect=frozenset({"PERF003"}),
        note="Gold-standard policy but the discriminator column has no "
        "btree index — the policy filter can't use one.",
        sql=_clean_tenant("metrics", floor=True).replace(
            "CREATE INDEX ON public.metrics (tenant_id);", ""
        ),
    ),
    Case(
        name="sec032-dormant-policies",
        kind="positive",
        expect=frozenset({"SEC032"}),
        note="A complete, correctly-scoped policy exists but RLS was never "
        "enabled — the policy is inert (dormant). SEC032 is the specific "
        "finding; it supersedes SEC001, and the WITH CHECK keeps SEC006 "
        "quiet so SEC032 is the only signal.",
        sql="""
CREATE TABLE public.drafts (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
CREATE POLICY drafts_iso ON public.drafts FOR ALL TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
""",
    ),
    # ---- more clean negatives (real-world shapes that must stay silent) ----
    Case(
        name="per-command-policies-clean",
        kind="negative",
        expect=frozenset(),
        note="Real apps split policies per command (SELECT/INSERT/UPDATE/"
        "DELETE). Each is correctly scoped and a restrictive floor is "
        "present — SEC006 must NOT fire (INSERT has WITH CHECK, UPDATE has "
        "both).",
        sql="""
CREATE TABLE public.tickets (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text);
ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tickets FORCE ROW LEVEL SECURITY;
CREATE POLICY tickets_sel ON public.tickets FOR SELECT TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY tickets_ins ON public.tickets FOR INSERT TO authenticated
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY tickets_upd ON public.tickets FOR UPDATE TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY tickets_del ON public.tickets FOR DELETE TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE POLICY tickets_floor ON public.tickets AS RESTRICTIVE FOR ALL TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE INDEX ON public.tickets (tenant_id);
""",
    ),
    Case(
        name="jwt-claim-tenant-clean",
        kind="negative",
        expect=frozenset(),
        note="Supabase JWT-claim tenancy: discriminator compared to a "
        "claim read from auth.jwt(), wrapped in (SELECT …). A common real "
        "shape that must lint clean.",
        sql=_clean_tenant(
            "comments",
            pred="tenant_id = (SELECT (auth.jwt() ->> 'tenant_id')::uuid)",
        ),
    ),
    Case(
        name="hyg002-placeholder-name",
        kind="positive",
        expect=frozenset({"HYG002"}),
        note="Policy named `tmp` — a forgotten migration scaffold. "
        "Otherwise gold-standard.",
        sql=_clean_tenant("widgets").replace("widgets_iso", "tmp"),
    ),
    Case(
        name="sec005-session-state-only",
        kind="positive",
        expect=frozenset({"SEC005"}),
        note="Policy gates on a session GUC with no own-column reference — "
        "admits/denies whole row sets by config alone. A restrictive floor "
        "(which does reference the column) keeps SEC007 quiet so SEC005 is "
        "the only signal.",
        sql="""
CREATE TABLE public.flags (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text);
ALTER TABLE public.flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.flags FORCE ROW LEVEL SECURITY;
CREATE POLICY flags_gate ON public.flags FOR ALL TO authenticated
    USING ((SELECT current_setting('app.enabled', true)) = 'true')
    WITH CHECK ((SELECT current_setting('app.enabled', true)) = 'true');
CREATE POLICY flags_floor ON public.flags AS RESTRICTIVE FOR ALL TO authenticated
    USING (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid))
    WITH CHECK (tenant_id = (SELECT current_setting('app.tenant_id', true)::uuid));
CREATE INDEX ON public.flags (tenant_id);
""",
    ),
    Case(
        name="postgrest-exposed-rls-off",
        kind="positive",
        expect=frozenset({"SEC001", "SEC049"}),
        note="The canonical PostgREST data-exposure incident: a public table "
        "with RLS off and SELECT granted to `authenticated` is readable at "
        "GET /rest/v1/psql_exposed. SEC049 names the HTTP-reachable "
        "consequence; SEC001 co-fires on the missing RLS.",
        sql="""
CREATE TABLE public.psql_exposed (id uuid PRIMARY KEY, body text);
GRANT SELECT ON public.psql_exposed TO authenticated;
""",
    ),
    # ---- policies that admit too much: one positive and one near-miss each ----
    #
    # Every note says what a caller of tenant A gets on Postgres (PG 15-18),
    # with one row per tenant in the table and all table privileges granted.
    Case(
        name="sec008-leftover-read-all",
        kind="positive",
        expect=frozenset({"SEC005", "SEC008", "SEC038"}),
        note="A leftover `FOR SELECT USING (true)` next to the real tenant "
        "policy. Permissive policies OR together: reads tenant B's row. Two "
        "documented companions: SEC005 (a constant names no column) and SEC038 "
        "(true with no JWT as well; it does not look at `TO`).",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR SELECT TO authenticated USING (true)"
        ),
    ),
    Case(
        name="sec008-public-flag-column-safe",
        kind="negative",
        expect=frozenset(),
        note="`USING (is_public = true)` holds the literal `true`, but as an "
        "operand: only rows marked public are shared. Does not read tenant "
        "B's private row.",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR SELECT TO authenticated USING (is_public = true)"
        ),
    ),
    Case(
        name="sec010-deny-by-policy",
        kind="positive",
        expect=frozenset({"SEC005", "SEC010"}),
        note="`FOR DELETE USING (false)` meant to forbid deletes. It denies "
        "nothing: the FOR ALL policy still admits them, so tenant A deletes "
        "its own row. SEC005: a constant names no column.",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR DELETE TO authenticated USING (false)"
        ),
    ),
    Case(
        name="sec010-false-operand-safe",
        kind="negative",
        expect=frozenset(),
        note="`is_public = false` compares a column with the literal; it is not "
        "a constant-false clause. Tenant A still deletes its own private row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND is_public = false)",
        ),
    ),
    Case(
        name="sec011-or-true-debug-branch",
        kind="positive",
        expect=frozenset({"SEC011", "SEC038"}),
        note="The tenant check with a debug `OR true` left in: reads tenant "
        "B's row. SEC038 proves the same: true with no JWT as well.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} OR true) "
            f"WITH CHECK ({_TENANT_PRED})",
        ),
    ),
    Case(
        name="sec011-or-column-is-true-safe",
        kind="negative",
        expect=frozenset(),
        note="`OR is_public = true`: the disjunct depends on the row, so it is "
        "not `OR true`. Does not read tenant B's private row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} OR is_public = true) "
            f"WITH CHECK ({_TENANT_PRED})",
        ),
    ),
    Case(
        name="sec018-role-name-as-tenant-key",
        kind="positive",
        expect=frozenset({"SEC018"}),
        note="Rows matched on `owner_role = current_user`. Every tenant shares "
        "the `authenticated` role, so rows stamped with it are visible to "
        "all: reads tenant B's row.",
        sql=_soft_delete_floor(
            "pages", "FOR ALL TO authenticated USING (owner_role = current_user)"
        ),
    ),
    Case(
        name="sec018-role-membership-escape-safe",
        kind="negative",
        expect=frozenset(),
        note="`pg_has_role(current_user, …)` as an admin branch: a privilege "
        "check, not a row key. `authenticated` is not a member, so it does "
        "not read tenant B's row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} OR "
            "pg_has_role(current_user, 'pg_read_all_data', 'MEMBER'))",
        ),
    ),
    Case(
        name="sec020-scoped-read-open-write",
        kind="positive",
        expect=frozenset({"SEC020"}),
        note="Tenant `USING`, `WITH CHECK (true)`: does not read tenant B's row "
        "but inserts one stamped with tenant B's id.",
        sql=_soft_delete_floor("pages", f"{_TENANT_ALL} WITH CHECK (true)"),
    ),
    Case(
        name="sec020-stricter-write-check-safe",
        kind="negative",
        expect=frozenset(),
        note="`WITH CHECK` differs from `USING` because it is stricter (new "
        "rows must also be private). An insert for tenant B is refused.",
        sql=_soft_delete_floor(
            "pages",
            f"{_TENANT_ALL} WITH CHECK ({_TENANT_PRED} AND is_public = false)",
        ),
    ),
    Case(
        name="sec026-like-session-value",
        kind="positive",
        expect=frozenset({"SEC026"}),
        note="`slug LIKE <session value>`: with the setting at `%` the pattern "
        "matches every slug, and tenant B's row is read.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(slug LIKE (SELECT current_setting('app.slug', true)))",
        ),
    ),
    Case(
        name="sec026-like-literal-pattern-safe",
        kind="negative",
        expect=frozenset(),
        note="The pattern is a literal the author wrote; the session value is "
        "compared with `=`. A setting of `%` does not read tenant B's row.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (slug LIKE 'p-%' AND "
            "slug = (SELECT current_setting('app.slug', true)))",
        ),
    ),
    Case(
        name="sec028-open-insert",
        kind="positive",
        expect=frozenset({"SEC005", "SEC028"}),
        note="`FOR INSERT WITH CHECK (true)` next to the tenant policy: inserts "
        "a row stamped with tenant B's id. SEC005: a constant names no column.",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR INSERT TO authenticated WITH CHECK (true)"
        ),
    ),
    Case(
        name="sec028-check-compares-with-true-safe",
        kind="negative",
        expect=frozenset(),
        note="A separate INSERT policy whose check is written `(…) = true`: the "
        "literal is an operand and the tenant is still checked. An insert for "
        "tenant B is refused.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            f"FOR INSERT TO authenticated WITH CHECK (({_TENANT_PRED}) = true)",
        ),
    ),
    Case(
        name="sec031-floor-that-is-true",
        kind="positive",
        expect=frozenset({"SEC005", "SEC008", "SEC031", "SEC038"}),
        note="A `USING (true)` read policy that relies on a tenant floor, whose "
        "`USING` was left at `true`: reads tenant B's row. SEC008 and "
        "SEC038 fire on the permissive half, SEC005 on both.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            "FOR SELECT TO authenticated USING (true)",
            "AS RESTRICTIVE FOR SELECT TO authenticated USING (true)",
        ),
    ),
    Case(
        name="sec031-floor-compares-with-true-safe",
        kind="negative",
        expect=frozenset(),
        note="A real floor written `(…) IS TRUE`. The permissive policy shares "
        "every public row; the floor cuts that to the caller's tenant. Does "
        "not read tenant B's row even when it is public.",
        sql=_soft_delete_floor(
            "pages",
            "FOR SELECT TO authenticated USING (is_public)",
            "FOR INSERT TO authenticated WITH CHECK "
            f"({_TENANT_PRED})",
            "AS RESTRICTIVE FOR ALL TO authenticated "
            f"USING (({_TENANT_PRED}) IS TRUE)",
        ),
    ),
    Case(
        name="sec033-user-metadata-tenant",
        kind="positive",
        expect=frozenset({"SEC033"}),
        note="The tenant id is read from `user_metadata`, which Supabase Auth lets "
        "users change for themselves: with tenant B's id there, tenant B's row is read.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = "
            "(SELECT (auth.jwt() -> 'user_metadata' ->> 'tenant_id')::uuid))",
        ),
    ),
    Case(
        name="sec033-app-metadata-tenant-safe",
        kind="negative",
        expect=frozenset(),
        note="The same shape on `app_metadata`, which Supabase Auth lets only an admin "
        "change. Tenant B's id in `user_metadata` does not read its row.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = "
            "(SELECT (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid))",
        ),
    ),
    Case(
        name="sec033-user-metadata-key-in-own-column-safe",
        kind="negative",
        expect=frozenset(),
        note="A `user_metadata` key inside the table's own jsonb column is row "
        "data, not a JWT claim. Tenant B's id in the JWT's `user_metadata` "
        "does not read its row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND "
            "(settings -> 'user_metadata' ->> 'hidden') IS NULL)",
        ),
    ),
    Case(
        name="sec039-anon-insert",
        kind="positive",
        expect=frozenset({"SEC039"}),
        note="An INSERT policy `TO anon`, as on a contact form: a client with no "
        "JWT writes a row for any tenant.",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR INSERT TO anon WITH CHECK (status = 'draft')"
        ),
    ),
    Case(
        name="sec039-anon-read-only-safe",
        kind="negative",
        expect=frozenset(),
        note="`anon` may read published rows, a deliberate public page. It "
        "writes nothing and does not read a private row.",
        sql=_soft_delete_floor(
            "pages", _TENANT_ALL, "FOR SELECT TO anon USING (is_public)"
        ),
    ),
    Case(
        name="sec040-check-forgets-tenant",
        kind="positive",
        expect=frozenset({"SEC040"}),
        note="`WITH CHECK` validates the status and forgets the tenant: does not "
        "read tenant B's row but inserts one stamped with tenant B's id.",
        sql=_soft_delete_floor(
            "pages", f"{_TENANT_ALL} WITH CHECK (status IN ('draft', 'review'))"
        ),
    ),
    Case(
        name="sec040-read-team-write-own-safe",
        kind="negative",
        expect=frozenset(),
        note="Read your team's rows, write rows you own: `WITH CHECK` binds the "
        "user and the tenant. An insert for tenant B is refused.",
        sql=_soft_delete_floor(
            "pages",
            f"{_TENANT_ALL} WITH CHECK ({_TENANT_PRED} AND user_id = (SELECT auth.uid()))",
            column="user_id uuid NOT NULL",
        ),
    ),
    # ---- other policy and table shapes: one positive and one near-miss each ----
    #
    # Same measurement as above. Where a rule is about something else than a
    # cross-tenant read, the note says what was measured instead.
    Case(
        name="sec007-no-restrictive-floor",
        kind="positive",
        expect=frozenset({"SEC007"}),
        note="A tenant policy and a public-page policy, both permissive, with no "
        "floor. They OR together: reads tenant B's public row.",
        sql=_clean_tenant("pages", floor=False).replace(
            "body text", "is_public bool NOT NULL DEFAULT false"
        )
        + "\nCREATE POLICY pages_public ON public.pages FOR SELECT TO authenticated "
        "USING (is_public);\nCREATE INDEX ON public.pages (is_public);",
    ),
    Case(
        name="sec007-read-only-floor-safe",
        kind="negative",
        expect=frozenset(),
        note="The same two policies with a restrictive tenant floor on reads. "
        "Does not read tenant B's row even when it is public.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            "FOR SELECT TO authenticated USING (is_public)",
            f"AS RESTRICTIVE FOR SELECT TO authenticated USING ({_TENANT_PRED})",
        ),
    ),
    Case(
        name="sec009-policies-never-written",
        kind="positive",
        expect=frozenset({"SEC009"}),
        note="RLS enabled and forced, the policies never written. Tenant A does "
        "not even read its own row.",
        sql="""
CREATE TABLE public.pages (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, slug text);
ALTER TABLE public.pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pages FORCE ROW LEVEL SECURITY;
""",
    ),
    Case(
        name="sec009-insert-only-drop-box-safe",
        kind="negative",
        expect=frozenset(),
        note="An insert-only table: nobody reads it, as in the case above, but "
        "by design. Tenant A inserts its own row; one for tenant B is refused.",
        sql=_soft_delete_floor(
            "pages", f"FOR INSERT TO authenticated WITH CHECK ({_TENANT_PRED})"
        ),
    ),
    Case(
        name="sec012-only-restrictive",
        kind="positive",
        expect=frozenset({"SEC012"}),
        note="The tenant policy was written `AS RESTRICTIVE`, so nothing grants "
        "access. Tenant A does not read its own row.",
        sql=_soft_delete_floor(
            "pages", f"AS RESTRICTIVE FOR ALL TO authenticated USING ({_TENANT_PRED})"
        ),
    ),
    Case(
        name="sec012-one-permissive-among-restrictive-safe",
        kind="negative",
        expect=frozenset(),
        note="Three restrictive policies and a single permissive one, which is "
        "enough. Tenant A reads its own row and not tenant B's.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            f"AS RESTRICTIVE FOR ALL TO authenticated USING ({_TENANT_PRED})",
            "AS RESTRICTIVE FOR DELETE TO authenticated USING (status = 'draft')",
        ),
    ),
    Case(
        name="sec019-setting-without-missing-ok",
        kind="positive",
        expect=frozenset({"SEC019"}),
        note="One-argument `current_setting`. With the setting present it "
        "isolates; in a session that never set it, every read raises "
        "`unrecognized configuration parameter`.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(tenant_id = (SELECT current_setting('app.tenant_id')::uuid))",
        ),
    ),
    Case(
        name="sec019-own-function-same-name-safe",
        kind="negative",
        expect=frozenset(),
        note="A project function that shares the name, takes one argument, and "
        "adds the prefix and `missing_ok` itself. A session that never set it "
        "reads no rows and gets no error. Also a near-miss for SEC024.",
        sql="CREATE FUNCTION public.current_setting(name text) RETURNS text "
        "LANGUAGE sql STABLE AS "
        "$$ SELECT pg_catalog.current_setting('app.' || name, true) $$;\n"
        + _soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(tenant_id = (SELECT public.current_setting('tenant_id')::uuid))",
        ),
    ),
    Case(
        name="sec021-seed-tenant-literal",
        kind="positive",
        expect=frozenset({"SEC021"}),
        note="The seed tenant's id was left in the policy. That is tenant B "
        "here: tenant A reads tenant B's row and not its own.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(tenant_id = 'bbbbbbbb-0000-4000-8000-000000000002')",
        ),
    ),
    Case(
        name="sec021-nil-id-fallback-safe",
        kind="negative",
        expect=frozenset(),
        note="The literal is only the fallback for an unset setting, and it is "
        "the nil id, which no tenant has. Tenant A reads its own row; a "
        "session without the setting reads none.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = (SELECT "
            "coalesce(current_setting('app.tenant_id', true), "
            "'00000000-0000-0000-0000-000000000000')::uuid))",
        ),
    ),
    Case(
        name="sec022-write-policies-missing",
        kind="positive",
        expect=frozenset({"SEC022"}),
        note="Only `FOR SELECT` policies. Tenant A reads its own row, but its "
        "insert is refused and its delete removes nothing, without an error.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR SELECT TO authenticated USING ({_TENANT_PRED})",
            floor_for="SELECT",
        ),
    ),
    Case(
        name="sec022-append-only-safe",
        kind="negative",
        expect=frozenset(),
        note="Read and insert policies, none for update or delete: an "
        "append-only table. Tenant A inserts its own row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR SELECT TO authenticated USING ({_TENANT_PRED})",
            f"FOR INSERT TO authenticated WITH CHECK ({_TENANT_PRED})",
            floor_for="SELECT",
        ),
    ),
    Case(
        name="sec024-setting-prefix-dropped",
        kind="positive",
        expect=frozenset({"SEC024"}),
        note="The application sets `app.tenant_id`, the policy reads "
        "`tenant_id`. Tenant A does not read its own row.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(tenant_id = (SELECT current_setting('tenant_id', true)::uuid))",
        ),
    ),
    Case(
        name="sec024-prefix-added-by-expression-safe",
        kind="negative",
        expect=frozenset(),
        note="The literal has no period, but it is one half of a concatenation "
        "that adds the prefix. Tenant A reads its own row.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = "
            "(SELECT current_setting('app.' || 'tenant_id', true)::uuid))",
        ),
    ),
    Case(
        name="sec025-membership-table-without-rls",
        kind="positive",
        expect=frozenset({"SEC001", "SEC025"}),
        note="Access comes from a membership table that has no RLS. Tenant A "
        "adds itself to tenant B there and then reads tenant B's row. SEC001 "
        "reports the membership table itself.",
        sql="CREATE TABLE public.members (tenant_id uuid, user_id uuid, "
        "PRIMARY KEY (user_id, tenant_id));\n"
        + _soft_delete_floor("pages", _MEMBER_ALL),
    ),
    Case(
        name="sec025-membership-table-with-rls-safe",
        kind="negative",
        expect=frozenset(),
        note="The same policy over a membership table with RLS, where a user "
        "reads their own entries and writes none. Tenant A cannot add itself "
        "to tenant B.",
        sql="""
CREATE TABLE public.members (tenant_id uuid, user_id uuid, PRIMARY KEY (user_id, tenant_id));
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.members FORCE ROW LEVEL SECURITY;
CREATE POLICY members_read ON public.members FOR SELECT TO authenticated
    USING (user_id = (SELECT auth.uid()));
CREATE POLICY members_floor ON public.members AS RESTRICTIVE FOR ALL TO authenticated
    USING (user_id = (SELECT auth.uid()));
"""
        + _soft_delete_floor("pages", _MEMBER_ALL),
    ),
    Case(
        name="sec027-user-column-not-scoped",
        kind="positive",
        expect=frozenset({"SEC027"}),
        note="The table has a `user_id`, the policy checks only the tenant: "
        "a user reads a colleague's row in the same tenant.",
        sql=_soft_delete_floor("pages", _TENANT_ALL, column="user_id uuid NOT NULL"),
    ),
    Case(
        name="sec027-user-column-in-restrictive-policy-safe",
        kind="negative",
        expect=frozenset(),
        note="The same permissive policy; the user check sits in a restrictive "
        "one. Does not read a colleague's row.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            "AS RESTRICTIVE FOR ALL TO authenticated "
            "USING (user_id = (SELECT auth.uid()))",
            column="user_id uuid NOT NULL",
        ),
    ),
    Case(
        name="sec030-nullable-tenant-column",
        kind="positive",
        expect=frozenset({"SEC030"}),
        note="`tenant_id` allows NULL. A row without a tenant is stored, and "
        "no tenant reads it.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nALTER TABLE public.pages ALTER COLUMN tenant_id DROP NOT NULL;",
    ),
    Case(
        name="sec030-nullable-filter-column-safe",
        kind="negative",
        expect=frozenset(),
        note="The nullable column compared with a session value is a filter "
        "(`region`), not the tenant key. A row without a region is hidden, and "
        "a row without a tenant cannot be stored.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND "
            "region = (SELECT current_setting('app.region', true)))",
            column="region text",
        ),
    ),
    Case(
        name="sec034-email-as-key",
        kind="positive",
        expect=frozenset({"SEC034"}),
        note="Rows keyed by e-mail. The row stores `Ann@example.com`, the JWT "
        "says `ann@example.com`: the owner does not read it.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (contact = (SELECT auth.email()))",
            column="contact text NOT NULL",
        ),
    ),
    Case(
        name="sec034-email-column-not-the-key-safe",
        kind="negative",
        expect=frozenset(),
        note="The policy reads the table's `email` column but matches the user "
        "by id. The owner reads the row whatever the case of the address.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(owner_id = (SELECT auth.uid()) AND email <> '')",
            column="email text NOT NULL, owner_id uuid NOT NULL",
        )
        + "\nCREATE INDEX ON public.pages (owner_id);",
    ),
    Case(
        name="sec035-global-unique-slug",
        kind="positive",
        expect=frozenset({"SEC035"}),
        note="`UNIQUE (slug)` across all tenants. Tenant A's insert with a slug "
        "that tenant B uses fails with `duplicate key`, which reveals it.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nALTER TABLE public.pages ADD UNIQUE (slug);",
    ),
    Case(
        name="sec035-tenant-last-in-unique-safe",
        kind="negative",
        expect=frozenset(),
        note="`UNIQUE (slug, tenant_id)`: the tenant is in the key, though not "
        "first. Tenant A's insert with tenant B's slug succeeds.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nALTER TABLE public.pages ADD UNIQUE (slug, tenant_id);",
    ),
    Case(
        name="sec036-any-admin-exists",
        kind="positive",
        expect=frozenset({"SEC036"}),
        note="The admin branch asks whether any admin exists, not whether the "
        "caller is one. A user who is no admin, but may read `auth.users`, "
        "reads tenant B's row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} OR EXISTS "
            "(SELECT 1 FROM auth.users u "
            "WHERE u.raw_app_meta_data ->> 'role' = 'admin'))",
        ),
    ),
    Case(
        name="sec036-caller-bound-in-join-safe",
        kind="negative",
        expect=frozenset(),
        note="The caller is bound, in a `JOIN … ON` and not in the `WHERE`. The "
        "same user does not read tenant B's row; an admin does.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} OR EXISTS "
            "(SELECT 1 FROM (VALUES ('admin')) AS r(name) JOIN auth.users u "
            "ON u.raw_app_meta_data ->> 'role' = r.name "
            "AND u.id = (SELECT auth.uid())))",
        ),
    ),
    Case(
        name="sec037-unknown-role-name",
        kind="positive",
        expect=frozenset({"PERF001", "SEC037"}),
        note="`auth.role()` is compared with `authenticted`, a typo. Tenant A "
        "does not read its own row. PERF001: the call is not wrapped in a "
        "`SELECT`. (SEC037 does not see the wrapped form yet.)",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND "
            "auth.role() = 'authenticted')",
        ),
    ),
    Case(
        name="sec037-unknown-word-in-own-column-safe",
        kind="negative",
        expect=frozenset(),
        note="`auth.role()` is compared with known names; the unknown word is "
        "compared with a column. Tenant A reads its own row.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND "
            "(SELECT auth.role()) IN ('authenticated', 'service_role') "
            "AND status <> 'authenticted')",
        ),
    ),
    Case(
        name="perf002-random-sample",
        kind="positive",
        expect=frozenset({"PERF002"}),
        note="`random() < 0.5` in the policy: the same query finds tenant A's "
        "own row on some runs and not on others.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND random() < 0.5)",
        ),
    ),
    Case(
        name="perf002-now-is-stable-safe",
        kind="negative",
        expect=frozenset(),
        note="`now()` changes between transactions but is STABLE: every run "
        "finds tenant A's own row until it expires.",
        sql=_soft_delete_floor(
            "pages",
            f"FOR ALL TO authenticated USING ({_TENANT_PRED} AND expires_at > now())",
            column="expires_at timestamptz NOT NULL DEFAULT 'infinity'",
        ),
    ),
    Case(
        name="perf004-lower-on-column",
        kind="positive",
        expect=frozenset({"PERF004"}),
        note="`lower(slug)` in the policy, a plain index on `slug`: with "
        "sequential scans discouraged the planner still has no index to use.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(lower(slug) = (SELECT current_setting('app.slug', true)))",
        ),
    ),
    Case(
        name="perf004-lower-on-value-safe",
        kind="negative",
        expect=frozenset(),
        note="`lower()` wraps the session value, not the column: the planner "
        "uses the index on `slug`.",
        sql=_soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(slug = (SELECT lower(current_setting('app.slug', true))))",
        ),
    ),
    Case(
        name="hyg003-policy-created-twice",
        kind="positive",
        expect=frozenset({"HYG003"}),
        note="The tenant policy exists twice under two names. Dropping one "
        "changes no result.",
        sql=_soft_delete_floor("pages", _TENANT_ALL, _TENANT_ALL),
    ),
    Case(
        name="hyg003-same-predicate-other-role-safe",
        kind="negative",
        expect=frozenset(),
        note="The same policy for another role. Dropping it takes that role's "
        "access away.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            f"FOR ALL TO app_authenticated USING ({_TENANT_PRED})",
        ),
    ),
    # ---- functions, triggers and views: one positive and one near-miss each ----
    #
    # Same measurement as above, with EXECUTE left as the case sets it.
    Case(
        name="sec013-definer-trigger-counts-all-rows",
        kind="positive",
        expect=frozenset({"SEC013", "SEC014"}),
        note="An insert trigger stamps the row with the table's row count. Its "
        "function is SECURITY DEFINER, so tenant A gets a count that includes "
        "tenant B's row. SEC014 reports the function itself.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + f"""
CREATE FUNCTION public.stamp() RETURNS trigger LANGUAGE plpgsql {_DEFINER} AS $$
BEGIN NEW.status := (SELECT count(*) FROM public.pages); RETURN NEW; END $$;
REVOKE EXECUTE ON FUNCTION public.stamp() FROM PUBLIC;
CREATE TRIGGER pages_stamp BEFORE INSERT ON public.pages
    FOR EACH ROW EXECUTE FUNCTION public.stamp();
""",
    ),
    Case(
        name="sec013-disabled-trigger-safe",
        kind="negative",
        expect=frozenset(),
        note="The trigger is disabled and its function runs as the caller. An "
        "insert by tenant A keeps the status it was given.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + """
CREATE FUNCTION public.stamp() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN NEW.status := (SELECT count(*) FROM public.pages); RETURN NEW; END $$;
CREATE TRIGGER pages_stamp BEFORE INSERT ON public.pages
    FOR EACH ROW EXECUTE FUNCTION public.stamp();
ALTER TABLE public.pages DISABLE TRIGGER pages_stamp;
""",
    ),
    Case(
        name="sec014-definer-function",
        kind="positive",
        expect=frozenset({"SEC014"}),
        note="A SECURITY DEFINER function owned by a superuser: tenant A reads "
        "tenant B's row through it. `anon` may not call it, so SEC042 is "
        "silent, and `pg_temp` is last in its path, so SEC015 is too.",
        sql=_soft_delete_floor("pages", _TENANT_ALL) + _all_slugs(_DEFINER),
    ),
    Case(
        name="sec014-invoker-function-safe",
        kind="negative",
        expect=frozenset(),
        note="The same function, switched to SECURITY INVOKER after it was "
        "created. Does not read tenant B's row.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs(_DEFINER)
        + "ALTER FUNCTION public.all_slugs() SECURITY INVOKER;",
    ),
    Case(
        name="sec015-definer-path-without-pg-temp",
        kind="positive",
        expect=frozenset({"SEC014", "SEC015"}),
        note="`search_path = pg_catalog, public` looks pinned, but Postgres still "
        "searches `pg_temp` first. The function reads a temporary table or view "
        "`pages` that the caller created, and a function in that view runs as "
        "the superuser.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs(
            "SECURITY DEFINER SET search_path = pg_catalog, public",
            body="SELECT slug FROM pages",
        ),
    ),
    Case(
        name="sec015-invoker-path-without-pg-temp-safe",
        kind="negative",
        expect=frozenset(),
        note="The same path on a SECURITY INVOKER function. The temporary table "
        "is read here too, but with the caller's own rights: it gains "
        "nothing.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs(
            "SECURITY INVOKER SET search_path = pg_catalog, public",
            body="SELECT slug FROM pages",
        ),
    ),
    Case(
        name="sec017-leakproof-that-leaks",
        kind="positive",
        expect=frozenset({"SEC017"}),
        note="Marked LEAKPROOF, but it raises a notice with its argument. The "
        "planner runs it before the policy: tenant A's query prints tenant "
        "B's slug.",
        sql=_soft_delete_floor("pages", _TENANT_ALL) + _NOTICE.format("LEAKPROOF"),
    ),
    Case(
        name="sec017-same-function-not-leakproof-safe",
        kind="negative",
        expect=frozenset(),
        note="The same function without the mark runs after the policy, however "
        "cheap it claims to be. Tenant A's query prints only its own slug.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _NOTICE.format("NOT LEAKPROOF"),
    ),
    Case(
        name="sec042-anon-calls-definer-function",
        kind="positive",
        expect=frozenset({"SEC014", "SEC042"}),
        note="EXECUTE was never revoked from PUBLIC: a client with no JWT reads "
        "every tenant's row.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs(_DEFINER)
        + "GRANT EXECUTE ON FUNCTION public.all_slugs() TO PUBLIC;",
    ),
    Case(
        name="sec042-owner-bound-by-rls",
        kind="positive",
        expect=frozenset({"SEC014"}),
        note="Near-miss for SEC042: `anon` may call it, but its owner is an "
        "ordinary role that the policies bind. A client with no JWT reads no "
        "row. SEC014 still asks for a review of any such function.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs(_DEFINER)
        + """
GRANT EXECUTE ON FUNCTION public.all_slugs() TO PUBLIC;
ALTER FUNCTION public.all_slugs() OWNER TO app_owner;
GRANT USAGE ON SCHEMA public TO app_owner;
GRANT SELECT ON public.pages TO app_owner;
""",
    ),
    Case(
        name="sec046-immutable-tenant-lookup",
        kind="positive",
        expect=frozenset({"SEC046"}),
        note="The function that reads the tenant is marked IMMUTABLE. A cached "
        "plan keeps the first tenant: after a switch to tenant B, the same "
        "prepared query still returns tenant A's row.",
        sql="CREATE FUNCTION public.cur_tenant() RETURNS uuid LANGUAGE sql IMMUTABLE "
        "AS $$ SELECT current_setting('app.tenant_id', true)::uuid $$;\n"
        + _soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = (SELECT public.cur_tenant()))",
        ),
    ),
    Case(
        name="sec046-immutable-cast-of-setting-safe",
        kind="negative",
        expect=frozenset(),
        note="The IMMUTABLE function only converts its argument; the policy "
        "itself reads the setting. After the switch the prepared query returns "
        "tenant B's row.",
        sql="CREATE FUNCTION public.to_tenant(v text) RETURNS uuid LANGUAGE sql "
        "IMMUTABLE AS $$ SELECT nullif(v, '')::uuid $$;\n"
        + _soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING (tenant_id = "
            "(SELECT public.to_tenant(current_setting('app.tenant_id', true))))",
        ),
    ),
    Case(
        name="sec055-policy-left-on-silent-form",
        kind="positive",
        expect=frozenset({"SEC055"}),
        note="`notes` raises when no tenant is set, `pages` was not converted. In "
        "a session without a tenant, `notes` fails and `pages` looks empty.",
        sql=_REQUIRE_TENANT
        + _soft_delete_floor("notes", _STRICT_ALL)
        + _soft_delete_floor("pages", _TENANT_ALL),
    ),
    Case(
        name="sec055-missing-ok-false-safe",
        kind="negative",
        expect=frozenset(),
        note="`pages` does not call the helper, but passes `false` to "
        "`current_setting`, which raises as well. In a session without a "
        "tenant both tables fail.",
        sql=_REQUIRE_TENANT
        + _soft_delete_floor("notes", _STRICT_ALL)
        + _soft_delete_floor(
            "pages",
            "FOR ALL TO authenticated USING "
            "(tenant_id = (SELECT current_setting('app.tenant_id', false)::uuid))",
        ),
    ),
    Case(
        name="view001-view-runs-as-owner",
        kind="positive",
        expect=frozenset({"VIEW001"}),
        note="A view without `security_invoker`, owned by a superuser: tenant A "
        "reads tenant B's row through it.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE VIEW public.slugs WITH (security_barrier = true) AS "
        "SELECT slug FROM public.pages;",
    ),
    Case(
        name="view001-invoker-spelled-on-safe",
        kind="negative",
        expect=frozenset(),
        note="`security_invoker = on`, another spelling of `true`. Does not read "
        "tenant B's row.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE VIEW public.slugs WITH (security_barrier = true, "
        "security_invoker = on) AS SELECT slug FROM public.pages;",
    ),
    Case(
        name="view002-filter-without-barrier",
        kind="positive",
        expect=frozenset({"VIEW002"}),
        note="The view hides drafts. Without `security_barrier` a cheap function "
        "in the caller's own `WHERE` runs before that filter and prints tenant "
        "A's draft slug; tenant B's stays hidden. (`LIKE` matters: Postgres "
        "runs a leakproof filter such as `=` first.)",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE VIEW public.slugs WITH (security_invoker = true) AS "
        "SELECT slug FROM public.pages WHERE status NOT LIKE 'draft%';",
    ),
    Case(
        name="view002-barrier-spelled-1-safe",
        kind="negative",
        expect=frozenset(),
        note="`security_barrier = 1`, another spelling of `true`. The same query "
        "prints nothing.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE VIEW public.slugs WITH (security_invoker = true, "
        "security_barrier = 1) AS "
        "SELECT slug FROM public.pages WHERE status NOT LIKE 'draft%';",
    ),
    Case(
        name="view003-matview-over-tenant-table",
        kind="positive",
        expect=frozenset({"VIEW003"}),
        note="A materialized view stores the rows its owner sees, and has no "
        "policies: tenant A reads tenant B's row in it.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE MATERIALIZED VIEW public.slugs AS SELECT slug FROM public.pages;",
    ),
    Case(
        name="view003-matview-names-table-in-text-safe",
        kind="negative",
        expect=frozenset(),
        note="A calendar that holds the table's name only as text. It stores no "
        "row of any tenant.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "\nCREATE MATERIALIZED VIEW public.slugs AS "
        "SELECT 'public.pages' AS slug, n AS day FROM generate_series(1, 7) AS n;",
    ),
    Case(
        name="view004-view-calls-definer-function",
        kind="positive",
        expect=frozenset({"SEC014", "VIEW004"}),
        note="The view has both flags, but takes its rows from a SECURITY DEFINER "
        "function: tenant A reads tenant B's row. SEC014 reports the function.",
        sql=_soft_delete_floor("pages", _TENANT_ALL) + _all_slugs(_DEFINER) + _FN_VIEW,
    ),
    Case(
        name="view004-view-calls-invoker-function-safe",
        kind="negative",
        expect=frozenset(),
        note="The same view over a SECURITY INVOKER function. Does not read "
        "tenant B's row.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _all_slugs("SECURITY INVOKER")
        + _FN_VIEW,
    ),
    # ---- roles, grants, inheritance and platform schemas ----
    #
    # One positive and one near-miss each, measured as above, but with only the
    # grants that the case or its note names.
    Case(
        name="sec016-bypassrls-role",
        kind="positive",
        expect=frozenset({"SEC016"}),
        note="With SELECT on the table, the role reads every tenant's row even "
        "though the table forces RLS.",
        sql=_BYPASS
        + _soft_delete_floor("pages", _TENANT_ALL)
        + "GRANT SELECT ON public.pages TO case_bypass;",
    ),
    Case(
        name="sec016-read-all-data-role-safe",
        kind="negative",
        expect=frozenset(),
        note="`pg_read_all_data` sounds like a bypass, but it only stands in for "
        "the grants. No policy names the role, so it reads no row.",
        sql=_WORKER
        + _soft_delete_floor("pages", _TENANT_ALL)
        + "GRANT pg_read_all_data TO case_worker;",
    ),
    Case(
        name="sec023-policy-for-bypassrls-role",
        kind="positive",
        expect=frozenset({"SEC016", "SEC023"}),
        note="The policy limits the role to one tenant, but the role skips every "
        "policy: with tenant A set, it reads tenant B's row. SEC016 reports the "
        "role.",
        sql=_BYPASS
        + _soft_delete_floor("pages", f"FOR ALL TO case_bypass USING ({_TENANT_PRED})")
        + "GRANT SELECT ON public.pages TO case_bypass;",
    ),
    Case(
        name="sec023-role-without-the-attribute-safe",
        kind="negative",
        expect=frozenset(),
        note="The same policy after the role lost the attribute. With tenant A "
        "set, it does not read tenant B's row.",
        sql=_BYPASS
        + _soft_delete_floor("pages", f"FOR ALL TO case_bypass USING ({_TENANT_PRED})")
        + "GRANT SELECT ON public.pages TO case_bypass;\n"
        "ALTER ROLE case_bypass NOBYPASSRLS;",
    ),
    Case(
        name="sec029-member-of-bypassrls-role",
        kind="positive",
        expect=frozenset({"SEC016", "SEC029"}),
        note="A session of `case_worker` reads no row; after "
        "`SET ROLE case_bypass` it reads every tenant's. SEC016 reports "
        "`case_bypass`.",
        sql=_BYPASS
        + _WORKER
        + _soft_delete_floor("pages", _TENANT_ALL)
        + "GRANT SELECT ON public.pages TO case_bypass, case_worker;\n"
        "GRANT case_bypass TO case_worker;",
    ),
    Case(
        name="sec029-membership-the-other-way",
        kind="positive",
        expect=frozenset({"SEC016"}),
        note="Near-miss for SEC029: here `case_bypass` is the member, and "
        "`case_worker` may not `SET ROLE` to it.",
        sql=_BYPASS
        + _WORKER
        + _soft_delete_floor("pages", _TENANT_ALL)
        + "GRANT SELECT ON public.pages TO case_bypass, case_worker;\n"
        "GRANT case_worker TO case_bypass;",
    ),
    Case(
        name="sec041-partition-granted-directly",
        kind="positive",
        expect=frozenset({"SEC041", "SEC049"}),
        note="RLS on the parent does not cover its partition: tenant A reads "
        "tenant B's row by naming `pages_0`, though not through `pages`. SEC049 "
        "reports that an API would serve `pages_0` unfiltered.",
        sql=_soft_delete_floor("pages", _TENANT_ALL, partition_by="HASH (id)")
        + _PARTITION
        + "GRANT SELECT ON public.pages, public.pages_0 TO authenticated;",
    ),
    Case(
        name="sec041-partition-not-granted-safe",
        kind="negative",
        expect=frozenset(),
        note="Only the parent is granted, and a partition does not inherit that: "
        "naming `pages_0` is a permission error.",
        sql=_soft_delete_floor("pages", _TENANT_ALL, partition_by="HASH (id)")
        + _PARTITION
        + "GRANT SELECT ON public.pages TO authenticated;",
    ),
    Case(
        name="sec043-inheriting-child-without-rls",
        kind="positive",
        expect=frozenset({"SEC001", "SEC043", "SEC049"}),
        note="The same with `INHERITS`: tenant A reads tenant B's row in "
        "`pages_old`, though not through `pages`. SEC001 reports the missing "
        "RLS, SEC049 the grant on such a table.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "CREATE TABLE public.pages_old () INHERITS (public.pages);\n"
        "GRANT SELECT ON public.pages, public.pages_old TO authenticated;",
    ),
    Case(
        name="sec043-child-with-its-own-policies-safe",
        kind="negative",
        expect=frozenset(),
        note="The child has the same policies as its parent. Neither table gives "
        "tenant A tenant B's row.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _soft_delete_floor("pages_old", _TENANT_ALL)
        + "ALTER TABLE public.pages_old INHERIT public.pages;\n"
        "GRANT SELECT ON public.pages, public.pages_old TO authenticated;",
    ),
    Case(
        name="sec044-future-tables-granted-to-public",
        kind="positive",
        expect=frozenset({"SEC044"}),
        note="A table created later without RLS is readable by `anon`, with no "
        "GRANT of its own.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC;",
    ),
    Case(
        name="sec044-future-sequences-granted-safe",
        kind="negative",
        expect=frozenset(),
        note="The default covers sequences, not tables: reading the later table "
        "is a permission error for `anon`.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO PUBLIC;",
    ),
    Case(
        name="sec045-email-column-granted-to-anon",
        kind="positive",
        expect=frozenset({"SEC045"}),
        note="Public pages are meant to be read without signing in, but the grant "
        "includes the author's email: `anon` reads it.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            "FOR SELECT TO anon USING (is_public)",
            column="email text",
        )
        + "GRANT SELECT (slug, email) ON public.pages TO anon;",
    ),
    Case(
        name="sec045-emailed-at-column-safe",
        kind="negative",
        expect=frozenset(),
        note="`emailed_at` only looks like an email column: it holds a time. The "
        "other columns are a permission error for `anon`.",
        sql=_soft_delete_floor(
            "pages",
            _TENANT_ALL,
            "FOR SELECT TO anon USING (is_public)",
            column="emailed_at timestamptz",
        )
        + "GRANT SELECT (slug, emailed_at) ON public.pages TO anon;",
    ),
    Case(
        name="sec047-anon-writes-foreign-key",
        kind="positive",
        expect=frozenset({"SEC039", "SEC047"}),
        note="`anon` sees no page, but may file a report about one. A report on an "
        "existing page is accepted, one on an unknown id is a foreign-key "
        "error, so `anon` learns which ids exist. SEC039 reports the anonymous "
        "write.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _soft_delete_floor(
            "reports",
            _REPORT_INSERT,
            column="page_id uuid REFERENCES public.pages (id)",
        )
        + "GRANT INSERT ON public.reports TO anon;",
    ),
    Case(
        name="sec047-same-column-without-foreign-key",
        kind="positive",
        expect=frozenset({"SEC039"}),
        note="Near-miss for SEC047: without the foreign key both reports are "
        "accepted, and `anon` learns nothing.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + _soft_delete_floor("reports", _REPORT_INSERT, column="page_id uuid")
        + "GRANT INSERT ON public.reports TO anon;",
    ),
    Case(
        name="sec048-member-of-table-owner",
        kind="positive",
        expect=frozenset({"SEC002", "SEC048"}),
        note="`case_worker` has no grant on the table, but is a member of its "
        "owner, and the table does not force RLS: it reads every tenant's row. "
        "SEC002 reports the table.",
        sql=_OWNED + "ALTER TABLE public.pages NO FORCE ROW LEVEL SECURITY;",
    ),
    Case(
        name="sec048-owner-bound-by-force-safe",
        kind="negative",
        expect=frozenset(),
        note="The same membership with RLS forced. `case_worker` reads no row.",
        sql=_OWNED,
    ),
    Case(
        name="sec050-policy-without-bucket",
        kind="positive",
        expect=frozenset({"SEC050"}),
        note="Written with the bucket `team` in mind, but it never says so: a "
        "signed-in user also reads `shared/` in the bucket `payroll`.",
        schemas=("public", "storage"),
        sql=_storage_objects("name NOT LIKE '%.tmp'"),
    ),
    Case(
        name="sec050-bucket-in-restrictive-policy-safe",
        kind="negative",
        expect=frozenset(),
        note="The same policy, with the bucket named in the restrictive one. "
        "Does not read the file in `payroll`.",
        schemas=("public", "storage"),
        sql=_storage_objects("bucket_id = 'team'"),
    ),
    Case(
        name="sec051-published-table-without-rls",
        kind="positive",
        expect=frozenset({"SEC032", "SEC049", "SEC051"}),
        note="The publication covers all tables, and RLS is off on this one, so its "
        "change stream carries both tenants' rows and there is no policy to "
        "filter them by. (Realtime itself was not run. By Supabase's "
        "documentation a subscriber also needs SELECT, granted here.) SEC032 "
        "reports the policies that are not in force, SEC049 the grant.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "ALTER TABLE public.pages DISABLE ROW LEVEL SECURITY;\n"
        "GRANT SELECT ON public.pages TO authenticated;\n"
        "CREATE PUBLICATION supabase_realtime FOR ALL TABLES;",
    ),
    Case(
        name="sec051-published-table-with-rls-safe",
        kind="negative",
        expect=frozenset(),
        note="The same with RLS on. The change stream is the same, but by "
        "Supabase's documentation Realtime sends an insert or update only to a "
        "subscriber who may read the row. (Deletes are not checked.)",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "GRANT SELECT ON public.pages TO authenticated;\n"
        "CREATE PUBLICATION supabase_realtime FOR ALL TABLES;",
    ),
    Case(
        name="sec052-view-over-auth-users",
        kind="positive",
        expect=frozenset({"SEC052"}),
        note="A signed-in user may not read `auth.users`, but reads every account "
        "through the view.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "CREATE VIEW public.people AS "
        "SELECT id, raw_app_meta_data FROM auth.users;\n"
        "GRANT SELECT ON public.people TO authenticated;",
    ),
    Case(
        name="sec052-view-of-own-account-safe",
        kind="negative",
        expect=frozenset(),
        note="The same view limited to the caller. A signed-in user reads one "
        "account, their own.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "CREATE VIEW public.people AS SELECT id, raw_app_meta_data "
        "FROM auth.users WHERE id = (SELECT auth.uid());\n"
        "GRANT SELECT ON public.people TO authenticated;",
    ),
    Case(
        name="sec053-foreign-table-granted-to-anon",
        kind="positive",
        expect=frozenset({"SEC053"}),
        note="`anon` reads the remote row. A policy cannot help: Postgres refuses "
        "to enable RLS on a foreign table.",
        sql=_foreign_customers("anon"),
    ),
    Case(
        name="sec053-foreign-table-for-backend-safe",
        kind="negative",
        expect=frozenset(),
        note="The same table, granted to a backend role only: a permission error "
        "for `anon`.",
        sql=_foreign_customers("app_owner"),
    ),
    Case(
        name="sec054-matview-granted-to-anon",
        kind="positive",
        expect=frozenset({"SEC054", "VIEW003"}),
        note="A client with no JWT reads every tenant's row. VIEW003 reports the "
        "materialized view itself.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "CREATE MATERIALIZED VIEW public.slugs AS SELECT slug FROM public.pages;\n"
        "GRANT SELECT ON public.slugs TO anon;",
    ),
    Case(
        name="sec054-invoker-view-granted-to-anon-safe",
        kind="negative",
        expect=frozenset(),
        note="The same query as a plain view that runs with the caller's rights. "
        "A client with no JWT reads no row, even with SELECT on the table.",
        sql=_soft_delete_floor("pages", _TENANT_ALL)
        + "CREATE VIEW public.slugs WITH (security_invoker = true, "
        "security_barrier = true) AS SELECT slug FROM public.pages;\n"
        "GRANT SELECT ON public.slugs, public.pages TO anon;",
    ),
]
