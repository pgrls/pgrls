"""The evidence file `pgrls attest` writes.

One JSON document recording what pgrls checked on a live database, when, and
what it found: every `pgrls verify` mode, the `pgrls report` posture and the
outcome of each lint rule. It adds no analysis of its own. What was *not*
checked is part of the record — schemas not scanned, tables without RLS,
disabled and unrun rules, configured exemptions — so the file never reads
safer than the database is.

Signing is left to tools made for it (`cosign sign-blob`); the file holds no
connection string.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from pgrls import __version__
from pgrls.config import Config
from pgrls.model import Schema
from pgrls.report import build_report
from pgrls.report import render_json as render_report_json
from pgrls.rules import Rule
from pgrls.verify import Mode, Verification
from pgrls.verify import render_json as render_verify_json
from pgrls.violations import Violation

FORMAT = "pgrls-attestation"
FORMAT_VERSION = 1

# What each mode's verdicts claim, for a reader who does not know pgrls.
CLAIMS: dict[Mode, str] = {
    "anon": (
        "isolated: the table's own policies let no unauthenticated session "
        "read any row. Reads through a view or a function are the "
        "reachability and escalation modes."
    ),
    "cross-tenant": (
        "isolated: the table's own policies let no session authenticated as "
        "one tenant read another tenant's row."
    ),
    "write": (
        "isolated: the table's own policies let no session authenticated as "
        "one tenant write or delete another tenant's row."
    ),
    "escalation": (
        "Lists only the ways found past a table's policies: a low-trust role "
        "that can become the table's owner, or a SECURITY DEFINER function "
        "an unauthenticated session can call. leak: the path exposes rows. "
        "isolated: the path exposes nothing more than a direct read does — "
        "NOT that the table is isolated; see the other modes. An empty list: "
        "no such path was found."
    ),
    "reachability": (
        "Lists only tables an unauthenticated session can reach through a "
        "view that runs as its owner. leak: the view exposes rows. An empty "
        "list: no such view was found."
    ),
}

LIMITS: tuple[str, ...] = (
    "Describes the scanned schemas as they were at generated_at. Any later "
    "change to a policy, grant, role, function or setting is not covered.",
    "unverified means pgrls makes no claim: neither safe nor unsafe.",
    "No proof covers a table listed in rls_disabled_tables or a schema listed "
    "in scope.schemas_not_scanned.",
    "Sessions are assumed to reach Postgres through an application or API "
    "that sets their identity. A client that can run SQL of its own can set "
    "the settings a policy reads and claim any tenant.",
    "The functions in scope.auth_functions are trusted to return the "
    "caller's identity.",
    "Superusers and BYPASSRLS roles are not bound by policies. Materialized "
    "view contents, replication, backups, and what a unique or foreign-key "
    "error reveals are not covered by the proofs.",
    "anon, cross-tenant and write read the policies, not the table's grants, "
    "so a leak may be on a table the session has no privilege on.",
)

# Rules that need an artifact a plain run does not have.
_NEEDS_ARTIFACT = {
    "HYG004": "needs a test-coverage artifact (`pgrls lint --coverage`)",
    "PERF005": "needs a runtime-statistics artifact (`pgrls lint --perf`)",
}


def snapshot_text(snapshot: Any) -> str:
    """A snapshot exactly as `pgrls snapshot` writes it.

    `schema_sha256` is the hash of these bytes, so `shasum -a 256` of a saved
    snapshot checks it without pgrls.
    """
    return json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n"


def _rule_record(rule: Rule, config: Config, found: list[Violation]) -> dict[str, Any]:
    record: dict[str, Any] = {
        "rule_id": rule.id,
        "title": rule.title,
        "severity": config.severity_overrides.get(rule.id, rule.severity),
    }
    if rule.id in config.disable:
        record["status"] = "disabled"
    elif rule.id in _NEEDS_ARTIFACT:
        record["status"] = "not_run"
        record["reason"] = _NEEDS_ARTIFACT[rule.id]
    elif found:
        record["status"] = "findings"
        record["findings"] = [
            {"severity": v.severity, "location": v.location, "message": v.message}
            for v in found
        ]
    else:
        record["status"] = "pass"
    options = config.rule_options.get(rule.id)
    if options:
        record["options"] = options
    return record


def build_attestation(
    schema: Schema,
    *,
    config: Config,
    rules: Sequence[Rule],
    violations: Sequence[Violation],
    verifications: Sequence[Verification],
    auth_functions: set[str] | frozenset[str],
    database: str,
    postgres_version: str,
    schemas_not_scanned: Sequence[str],
    generated_at: datetime,
) -> dict[str, Any]:
    """Assemble the evidence document from analysis already run."""
    by_rule: dict[str, list[Violation]] = {}
    for v in violations:
        by_rule.setdefault(v.rule_id, []).append(v)
    snapshot = snapshot_text(schema.to_snapshot())
    return {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "generated_at": generated_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "pgrls_version": __version__,
        "schema_sha256": hashlib.sha256(snapshot.encode("utf-8")).hexdigest(),
        "scope": {
            "database": database,
            "postgres_version": postgres_version,
            "schemas": list(config.schemas),
            "schemas_not_scanned": list(schemas_not_scanned),
            "auth_functions": sorted(auth_functions),
        },
        "limits": list(LIMITS),
        "rls_disabled_tables": sorted(
            t.qualified_name for t in schema.tables if not t.rls_enabled
        ),
        "proofs": [
            {"claim": CLAIMS[v.mode], **json.loads(render_verify_json(v))}
            for v in verifications
        ],
        "posture": json.loads(render_report_json(build_report(schema))),
        "rules": [_rule_record(r, config, by_rule.get(r.id, [])) for r in rules],
    }


def render(attestation: dict[str, Any]) -> str:
    # `default=str`: a TOML date in a custom rule's options is no JSON type.
    return json.dumps(attestation, indent=2, ensure_ascii=False, default=str)


def summary_line(attestation: dict[str, Any]) -> str:
    """One line on what was recorded, so a leak is not only in the file."""
    from pgrls._render_common import pluralize

    leaks = sum(p["summary"]["leak"] for p in attestation["proofs"])
    unverified = sum(p["summary"]["unverified"] for p in attestation["proofs"])
    off = len(attestation["rls_disabled_tables"])
    findings = sum(len(r.get("findings", [])) for r in attestation["rules"])
    return (
        f"recorded {leaks} {pluralize(leaks, 'leak')} and {unverified} unverified "
        f"across {len(attestation['proofs'])} proof modes, "
        f"{off} {pluralize(off, 'table')} without RLS, "
        f"{findings} lint {pluralize(findings, 'finding')}."
    )
