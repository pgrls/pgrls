"""`pgrls attest` — the RLS evidence file."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

import pytest
from click.testing import CliRunner

from pgrls import __version__
from pgrls.cli import main
from pgrls.rules import all_rules

_SCHEMA = """
    CREATE SCHEMA IF NOT EXISTS auth;
    CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE
        AS 'SELECT NULL::uuid';
    CREATE TABLE public.good (id int, tenant_id uuid NOT NULL);
    ALTER TABLE public.good ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.good FORCE ROW LEVEL SECURITY;
    CREATE POLICY p ON public.good USING (tenant_id = (SELECT auth.uid()));
    CREATE TABLE public.leaky (id int, tenant_id uuid NOT NULL);
    ALTER TABLE public.leaky ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.leaky FORCE ROW LEVEL SECURITY;
    CREATE POLICY p ON public.leaky
        USING (auth.uid() IS NULL OR tenant_id = auth.uid());
    CREATE TABLE public.plain (id int);
"""


def _attest(pg_url: str, *args: str):
    return CliRunner().invoke(main, ["attest", "--database-url", pg_url, *args])


def _evidence(pg_url: str, *args: str) -> dict:
    result = _attest(pg_url, *args)
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def _verdicts(evidence: dict, mode: str) -> dict[str, str]:
    (proof,) = [p for p in evidence["proofs"] if p["mode"] == mode]
    return {t["table"]: t["verdict"] for t in proof["tables"]}


def _rule(evidence: dict, rule_id: str) -> dict:
    (rule,) = [r for r in evidence["rules"] if r["rule_id"] == rule_id]
    return rule


def test_attest_records_what_was_checked_and_when(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    before = datetime.now(timezone.utc).replace(microsecond=0)
    evidence = _evidence(pg_url)
    assert (evidence["format"], evidence["format_version"]) == ("pgrls-attestation", 1)
    assert evidence["pgrls_version"] == __version__
    made = datetime.fromisoformat(evidence["generated_at"])
    assert before <= made <= datetime.now(timezone.utc)
    assert evidence["scope"]["schemas"] == ["public"]
    assert evidence["scope"]["database"] == "postgres"
    assert evidence["scope"]["postgres_version"]


def test_attest_records_leaks_and_still_exits_zero(pg_url, apply_sql) -> None:
    # It records; `pgrls verify` gates.
    apply_sql(_SCHEMA)
    evidence = _evidence(pg_url)
    assert _verdicts(evidence, "anon") == {
        "public.good": "isolated", "public.leaky": "leak"}
    assert _verdicts(evidence, "cross-tenant")["public.good"] == "isolated"
    assert _verdicts(evidence, "write")["public.good"] == "isolated"


def test_attest_carries_every_verify_mode_with_what_it_claims(pg_url, apply_sql) -> None:
    # A new `verify` mode must be added here, not silently left out.
    from typing import get_args

    from pgrls.verify import Mode
    apply_sql(_SCHEMA)
    proofs = _evidence(pg_url)["proofs"]
    assert {p["mode"] for p in proofs} == set(get_args(Mode))
    assert all(p["claim"] for p in proofs)


def test_attest_matches_verify(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    evidence = _evidence(pg_url)
    for proof in evidence["proofs"]:
        result = CliRunner().invoke(main, [
            "verify", "--database-url", pg_url, "--mode", proof["mode"], "--format", "json"])
        verify = json.loads(result.stdout)
        for table in proof["tables"]:
            for policy in table["policies"]:
                policy.pop("tenant_column", None)
                policy.pop("other_tenant_columns", None)
        assert proof["tables"] == verify["tables"], proof["mode"]
        assert proof["summary"] == verify["summary"], proof["mode"]


def test_attest_shows_a_table_that_leaks_only_through_a_view(pg_url, apply_sql) -> None:
    # `anon` proves the table itself; the evidence must not stop there.
    apply_sql(_SCHEMA + """
        CREATE VIEW public.good_v AS SELECT * FROM public.good;
        GRANT SELECT ON public.good_v TO PUBLIC;
    """)
    evidence = _evidence(pg_url)
    assert _verdicts(evidence, "anon")["public.good"] == "isolated"
    assert _verdicts(evidence, "reachability")["public.good"] == "leak"


def test_attest_names_the_tables_no_proof_covers(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    assert _evidence(pg_url)["rls_disabled_tables"] == ["public.plain"]


def test_attest_names_the_schemas_it_did_not_scan(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA + "CREATE SCHEMA billing; CREATE TABLE billing.cards (id int);")
    assert _evidence(pg_url)["scope"]["schemas_not_scanned"] == ["auth", "billing"]
    both = _evidence(pg_url, "--schemas", "public,billing")
    assert both["scope"]["schemas_not_scanned"] == ["auth"]
    assert "billing.cards" in both["rls_disabled_tables"]


def test_attest_fingerprint_is_the_hash_of_the_snapshot_file(
    pg_url, apply_sql, tmp_path
) -> None:
    # `shasum -a 256 schema.json` checks it, without pgrls.
    apply_sql(_SCHEMA)
    path = tmp_path / "schema.json"
    result = CliRunner().invoke(
        main, ["snapshot", "--database-url", pg_url, "-o", str(path)])
    assert result.exit_code == 0, result.output
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert _evidence(pg_url)["schema_sha256"] == digest
    apply_sql("ALTER TABLE public.good NO FORCE ROW LEVEL SECURITY")
    assert _evidence(pg_url)["schema_sha256"] != digest


def test_attest_lists_every_rule_with_its_outcome(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    evidence = _evidence(pg_url)
    assert [r["rule_id"] for r in evidence["rules"]] == [r.id for r in all_rules()]
    leak = _rule(evidence, "SEC004")
    assert leak["status"] == "findings"
    assert leak["findings"][0]["location"] == "public.leaky.p"
    assert _rule(evidence, "SEC032")["status"] == "pass"
    # Inert without an artifact: a pass would claim a check that never ran.
    for rule_id in ("HYG004", "PERF005"):
        assert _rule(evidence, rule_id)["status"] == "not_run"
        assert _rule(evidence, rule_id)["reason"]


def test_attest_shows_what_the_config_silenced(pg_url, apply_sql, tmp_path) -> None:
    apply_sql(_SCHEMA)
    config = tmp_path / "pgrls.toml"
    config.write_text(
        '[lint]\ndisable = ["SEC004"]\n'
        '[lint.rules.SEC001]\nallowlist = ["public.plain"]\n'
        '[lint.rules.SEC003]\nseverity = "info"\n')
    evidence = _evidence(pg_url, "--config", str(config))
    assert _rule(evidence, "SEC004")["status"] == "disabled"
    assert _rule(evidence, "SEC001")["status"] == "pass"
    assert _rule(evidence, "SEC001")["options"] == {"allowlist": ["public.plain"]}
    assert _rule(evidence, "SEC003")["severity"] == "info"
    assert evidence["rls_disabled_tables"] == ["public.plain"]
    # Disabling the rule does not hide the leak.
    assert _verdicts(evidence, "anon")["public.leaky"] == "leak"


def test_attest_auth_function_is_used_and_recorded(pg_url, apply_sql) -> None:
    apply_sql("""
        CREATE SCHEMA app;
        CREATE FUNCTION app.me() RETURNS uuid LANGUAGE sql STABLE AS 'SELECT NULL::uuid';
        CREATE TABLE public.t (id int, tenant_id uuid NOT NULL);
        ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.t FORCE ROW LEVEL SECURITY;
        CREATE POLICY p ON public.t USING (tenant_id = app.me());
    """)
    assert _verdicts(_evidence(pg_url), "cross-tenant")["public.t"] == "unverified"
    evidence = _evidence(pg_url, "--auth-function", "app.me")
    assert _verdicts(evidence, "cross-tenant")["public.t"] == "isolated"
    assert "app.me" in evidence["scope"]["auth_functions"]


def test_attest_output_holds_no_connection_string(pg_url, apply_sql, tmp_path) -> None:
    apply_sql(_SCHEMA)
    path = tmp_path / "evidence.json"
    result = _attest(pg_url, "-o", str(path))
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    text = path.read_text(encoding="utf-8")
    assert json.loads(text)["format"] == "pgrls-attestation"
    assert pg_url not in text and "postgresql://" not in text


def test_attest_says_on_stderr_what_it_recorded(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    result = _attest(pg_url)
    assert "leak" in result.stderr and "1 table without RLS" in result.stderr
    assert "1 schema not scanned" in result.stderr  # auth


def test_attest_without_a_database_is_a_clean_error() -> None:
    result = CliRunner().invoke(main, ["attest"], env={"DATABASE_URL": ""})
    assert result.exit_code == 2
    assert "No database connection" in result.output


@pytest.mark.parametrize("options", [
    '[lint.rules.SEC001]\nallowlist = "public.plain"\n',
    '[lint.rules.SEC004]\nanon_roles = "anon"\n',
])
def test_attest_bad_rule_option_is_a_clean_error(pg_url, apply_sql, tmp_path, options) -> None:
    apply_sql(_SCHEMA)
    config = tmp_path / "pgrls.toml"
    config.write_text(options)
    result = _attest(pg_url, "--config", str(config))
    assert result.exit_code == 2, result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("door", [
    "CREATE VIEW api.good_v AS SELECT * FROM public.good",
    "CREATE FUNCTION api.peek() RETURNS SETOF public.good LANGUAGE sql SECURITY DEFINER "
    "AS 'SELECT * FROM public.good'",
])
def test_attest_names_an_unscanned_schema_that_holds_only_doors(pg_url, apply_sql, door) -> None:
    # PostgREST's layout: tables in one schema, the API's views in another.
    apply_sql(_SCHEMA + f"CREATE SCHEMA api; {door};")
    assert "api" in _evidence(pg_url)["scope"]["schemas_not_scanned"]


def test_attest_records_who_counts_as_anonymous_and_as_a_tenant(
    pg_url, apply_sql, tmp_path
) -> None:
    # Each proof holds only for these: `TO web_anon USING (true)` is isolated
    # from `anon`, not from an API that logs in as web_anon.
    apply_sql(_SCHEMA)
    proofs = {p["mode"]: p for p in _evidence(pg_url)["proofs"]}
    for mode in ("anon", "escalation", "reachability"):
        assert proofs[mode]["anonymous_roles"] == ["PUBLIC", "anon"]
    for mode in ("cross-tenant", "write"):
        assert "tenant_id" in proofs[mode]["tenant_columns"]
        assert "anonymous_roles" not in proofs[mode]
    config = tmp_path / "pgrls.toml"
    config.write_text(
        '[lint.rules.SEC004]\nanon_roles = ["web_anon"]\n'
        '[lint.rules.SEC042]\nanon_roles = []\n'
        '[lint.rules.SEC021]\nidentity_columns = ["status"]\n')
    proofs = {p["mode"]: p for p in _evidence(pg_url, "--config", str(config))["proofs"]}
    assert proofs["anon"]["anonymous_roles"] == ["web_anon"]
    assert proofs["reachability"]["anonymous_roles"] == ["web_anon"]
    # An empty list is read as the default set.
    assert proofs["escalation"]["anonymous_roles"] == ["PUBLIC", "anon"]
    assert proofs["write"]["tenant_columns"] == ["status"]


def test_attest_credits_a_finding_to_the_rule_that_made_it(
    pg_url, apply_sql, tmp_path, monkeypatch
) -> None:
    # A custom rule may stamp another id on its findings: no "pass" for it.
    apply_sql(_SCHEMA)
    (tmp_path / "acme_attest_rules.py").write_text(
        "from pgrls.violations import Violation\n"
        "class R:\n"
        "    id = 'ACME001'; severity = 'error'; title = 't'\n"
        "    def check(self, schema, options):\n"
        "        return [Violation('ACME001a', 'error', 't', 'm', 'public.good')]\n"
        "RULES = [R()]\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    config = tmp_path / "pgrls.toml"
    config.write_text('[lint]\nextra_rules = ["acme_attest_rules"]\n')
    rule = _rule(_evidence(pg_url, "--config", str(config)), "ACME001")
    assert rule["status"] == "findings"
    assert [f["rule_id"] for f in rule["findings"]] == ["ACME001a"]


def test_attest_findings_match_lint(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA)
    lint = json.loads(CliRunner().invoke(
        main, ["lint", "--database-url", pg_url, "--format", "json"]).stdout)["violations"]
    found = [f for r in _evidence(pg_url)["rules"] for f in r.get("findings", [])]
    key = ("rule_id", "severity", "location", "message")
    assert [tuple(f[k] for k in key) for f in found] == [
        tuple(v[k] for k in key) for v in lint]


def test_attest_shows_a_lowered_severity(pg_url, apply_sql, tmp_path) -> None:
    apply_sql(_SCHEMA)
    config = tmp_path / "pgrls.toml"
    config.write_text('[lint.rules.SEC004]\nseverity = "info"\n')
    rule = _rule(_evidence(pg_url, "--config", str(config)), "SEC004")
    assert (rule["severity"], rule["default_severity"]) == ("info", "error")
    assert "default_severity" not in _rule(_evidence(pg_url), "SEC004")


def test_attest_refuses_to_write_invalid_json(pg_url, apply_sql, tmp_path) -> None:
    apply_sql(_SCHEMA)
    config = tmp_path / "pgrls.toml"
    config.write_text("[lint.rules.SEC001]\nweight = nan\n")
    result = _attest(pg_url, "--config", str(config))
    assert result.exit_code == 2, result.output
    assert "NaN" not in result.stdout


def test_attest_names_the_column_each_tenant_proof_is_about(pg_url, apply_sql) -> None:
    # Scoped by user_id: a row stamped with another tenant's tenant_id is
    # accepted, so "isolated" must not read as covering tenant_id.
    apply_sql(_SCHEMA + """
        CREATE TABLE public.docs (id int, tenant_id uuid, user_id uuid);
        ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;
        CREATE POLICY p ON public.docs USING (user_id = (SELECT auth.uid()));
        CREATE POLICY q ON public.docs FOR SELECT USING (id = 1);
    """)
    proofs = {p["mode"]: p for p in _evidence(pg_url)["proofs"]}
    for mode in ("cross-tenant", "write"):
        policies = {
            (t["table"], p["policy"]): p
            for t in proofs[mode]["tables"] for p in t["policies"]
        }
        docs = policies["public.docs", "p"]
        assert docs["verdict"] == "isolated"
        assert docs["tenant_column"] == "user_id"
        assert docs["other_tenant_columns"] == ["tenant_id"]
        good = policies["public.good", "p"]
        assert (good["tenant_column"], good["other_tenant_columns"]) == ("tenant_id", [])
    # No claim, so no column.
    assert "tenant_column" not in next(
        p for t in proofs["cross-tenant"]["tables"] for p in t["policies"]
        if p["policy"] == "q")
    assert all(
        "tenant_column" not in p for t in proofs["anon"]["tables"] for p in t["policies"])


def test_attest_reads_one_state_of_the_database(pg_url, apply_sql, monkeypatch) -> None:
    # A migration committing part-way must not leave a mix of before and after.
    import pgrls.cli as cli
    apply_sql(_SCHEMA)
    seen = []
    real = cli.introspect

    def introspect(conn, **kwargs):
        seen.append(conn.execute("SHOW transaction_isolation").fetchone()[0])
        return real(conn, **kwargs)

    monkeypatch.setattr(cli, "introspect", introspect)
    _evidence(pg_url)
    assert seen == ["repeatable read"]


def test_attest_names_the_relations_rls_cannot_protect(pg_url, apply_sql) -> None:
    apply_sql(_SCHEMA + """
        CREATE EXTENSION IF NOT EXISTS file_fdw;
        CREATE SERVER attest_files FOREIGN DATA WRAPPER file_fdw;
        CREATE FOREIGN TABLE public.customers (id int) SERVER attest_files
            OPTIONS (filename '/dev/null');
        CREATE MATERIALIZED VIEW public.totals AS SELECT count(*) AS n FROM public.good;
    """)
    try:
        result = _attest(pg_url)
        evidence = json.loads(result.stdout)
        assert evidence["foreign_tables"] == ["public.customers"]
        assert evidence["materialized_views"] == ["public.totals"]
        assert "2 tables without RLS" in result.stderr  # public.plain too
    finally:
        apply_sql("DROP EXTENSION file_fdw CASCADE")


def _policies(evidence: dict, mode: str, table: str) -> dict[str, dict]:
    (proof,) = [p for p in evidence["proofs"] if p["mode"] == mode]
    return {p["policy"]: p for t in proof["tables"] if t["table"] == table
            for p in t["policies"]}


def test_attest_other_tenant_columns_are_found_by_any_spelling(
    pg_url, apply_sql, tmp_path
) -> None:
    # A config that narrows the prover's columns must not hide the rest.
    apply_sql("""
        CREATE TABLE public.docs (id int, "tenantId" text, org_id text, user_id text);
        ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;
        CREATE POLICY p ON public.docs USING (user_id = current_setting('app.u', true));
    """)
    config = tmp_path / "pgrls.toml"
    config.write_text('[lint.rules.SEC021]\nidentity_columns = ["user_id"]\n')
    policy = _policies(
        _evidence(pg_url, "--config", str(config)), "cross-tenant", "public.docs")["p"]
    assert policy["tenant_column"] == "user_id"
    assert policy["other_tenant_columns"] == ["org_id", "tenantId"]


def test_attest_names_a_dotted_column_in_full(pg_url, apply_sql) -> None:
    apply_sql("""
        CREATE TABLE public.docs (id int, "x.tenant_id" text, tenant_id text);
        ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;
        CREATE POLICY p ON public.docs
            USING ("x.tenant_id" = current_setting('app.t', true));
    """)
    policy = _policies(_evidence(pg_url), "cross-tenant", "public.docs")["p"]
    assert policy["tenant_column"] == "x.tenant_id"
    assert policy["other_tenant_columns"] == ["tenant_id"]


def test_attest_tells_two_tables_with_one_dotted_name_apart(pg_url, apply_sql) -> None:
    # a."b.c" and "a.b".c both print as `a.b.c`.
    apply_sql("""
        CREATE SCHEMA a; CREATE SCHEMA "a.b";
        CREATE TABLE a."b.c" (id int, tenant_id text);
        CREATE TABLE "a.b".c (id int, user_id text);
        ALTER TABLE a."b.c" ENABLE ROW LEVEL SECURITY;
        ALTER TABLE a."b.c" FORCE ROW LEVEL SECURITY;
        ALTER TABLE "a.b".c ENABLE ROW LEVEL SECURITY;
        ALTER TABLE "a.b".c FORCE ROW LEVEL SECURITY;
        CREATE POLICY p1 ON a."b.c" USING (tenant_id = current_setting('app.t', true));
        CREATE POLICY p2 ON "a.b".c USING (user_id = current_setting('app.u', true));
    """)
    policies = _policies(_evidence(pg_url, "--schemas", "a,a.b"), "cross-tenant", "a.b.c")
    assert {n: p["tenant_column"] for n, p in policies.items()} == {
        "p1": "tenant_id", "p2": "user_id"}


def test_attest_says_a_table_is_as_open_as_its_loosest_policy(pg_url, apply_sql) -> None:
    # Permissive policies are OR-ed: `by_user` lets another tenant's row past
    # `by_tenant`, so the claim is per policy.
    apply_sql("""
        CREATE TABLE public.t (id int, tenant_id text NOT NULL, user_id text NOT NULL);
        ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.t FORCE ROW LEVEL SECURITY;
        CREATE POLICY by_tenant ON public.t FOR SELECT
            USING (tenant_id = current_setting('app.tenant_id', true));
        CREATE POLICY by_user ON public.t FOR SELECT
            USING (user_id = current_setting('app.user_id', true));
    """)
    evidence = _evidence(pg_url)
    policies = _policies(evidence, "cross-tenant", "public.t")
    assert {n: p["tenant_column"] for n, p in policies.items()} == {
        "by_tenant": "tenant_id", "by_user": "user_id"}
    for proof in evidence["proofs"]:
        if proof["mode"] in ("cross-tenant", "write"):
            assert "only if every policy" in proof["claim"]
