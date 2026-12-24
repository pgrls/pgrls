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
    assert _evidence(pg_url)["scope"]["schemas_not_scanned"] == ["billing"]
    both = _evidence(pg_url, "--schemas", "public,billing")
    assert both["scope"]["schemas_not_scanned"] == []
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
