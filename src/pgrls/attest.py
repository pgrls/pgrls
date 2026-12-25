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
from pgrls.diff._z3_compare import cross_tenant_session_identity
from pgrls.model import Schema
from pgrls.report import build_report
from pgrls.report import render_json as render_report_json
from pgrls.rules import Rule
from pgrls.rules.sec021 import AXIS_IDENTITY_COLUMNS
from pgrls.verify import Mode, Verification, checked_ast
from pgrls.verify import render_json as render_verify_json
from pgrls.violations import Violation

FORMAT = "pgrls-attestation"
FORMAT_VERSION = 1

_PER_POLICY = (
    "tenant_column is the one column that policy's proof is about. A "
    "table lets through whatever any one of its policies does, so it is "
    "isolated by a column only if every policy listed for it names that "
    "column. other_tenant_columns are the table's other columns whose names "
    "suggest a tenant or a user, and the proof says nothing about them; the "
    "list goes by name, so an empty one does not mean there is no other. "
)

# What each mode's verdicts claim, for a reader who does not know pgrls.
CLAIMS: dict[Mode, str] = {
    "anon": (
        "isolated: the table's own policies let no unauthenticated session, "
        "running as one of anonymous_roles, read any row. Reads through a "
        "view or a function are the reachability and escalation modes."
    ),
    "cross-tenant": (
        "Each policy's isolated: the policy, with the table's restrictive "
        "policies, admits to a session that carries one tenant's identity no "
        "row whose tenant_column holds another. "
        + _PER_POLICY
        + "What a signed-in session reads through a view or a function is "
        "checked by no mode."
    ),
    "write": (
        "Each policy's isolated: the policy, with the table's restrictive "
        "policies, lets a session that carries one tenant's identity insert, "
        "update or delete no row whose tenant_column holds another. "
        + _PER_POLICY
        + "What a signed-in session writes through a view or a function is "
        "checked by no mode."
    ),
    "anon-write": (
        "isolated: the table's own policies let no unauthenticated session, "
        "running as one of anonymous_roles, insert, update or delete any row. "
        "Verdicts are per policy and command. An update may pass one policy's "
        "check on the existing row and another's on the new one, so a policy "
        "can leak only together with another. A table meant to take anonymous "
        "inserts is a leak too. Writes through a view, a function or a trigger "
        "are checked by no mode."
    ),
    "escalation": (
        "Lists ways found past a table's policies: a low-trust role that is a "
        "member of the table's owner, where RLS is not FORCE'd and the owner "
        "is neither a superuser nor BYPASSRLS; or a SECURITY DEFINER function "
        "one of anonymous_roles can call. leak: the path exposes rows. "
        "isolated: not counted as a further leak, because the policies it "
        "gets past already admit every row — NOT that the table is isolated, "
        "nor that the role gains nothing. An empty list means only that no "
        "path of these two kinds was found in the scanned schemas."
    ),
    "reachability": (
        "Lists tables one of anonymous_roles can reach through a view that "
        "runs as its owner. leak: the view exposes rows. isolated: the table "
        "already gives an unauthenticated session every row directly, so the "
        "view adds nothing — NOT that the table is isolated. An empty list "
        "means only that no such view was found in the scanned schemas."
    ),
}

LIMITS: tuple[str, ...] = (
    "Describes the scanned schemas as they were at generated_at. Any later "
    "change to a policy, grant, role, function or setting is not covered.",
    "unverified means pgrls makes no claim: neither safe nor unsafe.",
    "No proof covers a table listed in rls_disabled_tables, or anything in "
    "foreign_tables or materialized_views, which row-level security cannot "
    "protect. Nothing in a schema listed in scope.schemas_not_scanned was "
    "looked at, including views and functions there that expose a scanned "
    "table. System schemas (pg_*, information_schema) are not scanned or "
    "listed.",
    "An unauthenticated session is taken to run as one of the anonymous_roles "
    "each proof lists. If your API uses another role for it, the anon, "
    "anon-write, escalation and reachability verdicts do not describe that session.",
    "The write proof is about sessions that carry a tenant's identity; the "
    "anon-write proof is about sessions that carry none.",
    "Sessions are assumed to reach Postgres through an application or API "
    "that sets their identity. A client that can run SQL of its own can set "
    "the settings a policy reads and claim any tenant.",
    "The functions in scope.auth_functions are trusted to return the "
    "caller's identity.",
    "Policies do not bind superusers, BYPASSRLS roles, or the owner of a "
    "table without FORCE ROW LEVEL SECURITY (posture shows force_rls), nor a "
    "role that can become one of them. The owner of a table can also turn "
    "FORCE off.",
    "A query on a partitioned or inheritance parent is governed by the "
    "parent's policies, not the child's.",
    "Row-level security does not apply to TRUNCATE, to rows a foreign key's "
    "CASCADE, SET NULL or SET DEFAULT action changes, to replication or to "
    "backups, and a unique or foreign-key error can reveal that a hidden row "
    "exists. The proofs cover none of these.",
    "posture describes settings, not isolation. protected means only that RLS "
    "is on, FORCE'd and has a permissive policy, whatever that policy admits; "
    "covered-by-parent is a partition with RLS off, whose own rows a query "
    "naming it reads unfiltered.",
    "schema_sha256 identifies the recorded schema, with the server's roles and "
    "memberships. It does not cover every function a policy calls: one can "
    "change without changing the hash.",
    "anon, cross-tenant, write and anon-write read the policies, not the "
    "table's grants, "
    "so a leak may be on a table the session has no privilege on.",
    "A rule with status pass reported nothing under the options shown. It is "
    "a heuristic check, not a proof.",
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


def _assumptions(
    mode: Mode,
    anonymous_roles: dict[Mode, set[str] | None],
    tenant_columns: set[str] | frozenset[str],
) -> dict[str, list[str]]:
    """The configured names a mode's verdicts hold for."""
    if mode in ("cross-tenant", "write"):
        return {"tenant_columns": sorted(tenant_columns)}
    # `verify` reads an empty set as the default one.
    return {"anonymous_roles": sorted(anonymous_roles[mode] or {"anon", "PUBLIC"})}


def _squash(column: str) -> str:
    """`tenantId`, `Tenant_ID` and `tenant_id` alike."""
    return column.replace("_", "").lower()


def _proof_record(
    v: Verification,
    schema: Schema,
    auth_functions: set[str] | frozenset[str],
    anonymous_roles: dict[Mode, set[str] | None],
    tenant_columns: set[str] | frozenset[str],
) -> dict[str, Any]:
    """`pgrls verify --format json` for one mode, plus what it holds for."""
    record: dict[str, Any] = {
        "claim": CLAIMS[v.mode],
        **_assumptions(v.mode, anonymous_roles, tenant_columns),
        **json.loads(render_verify_json(v)),
    }
    if v.mode not in ("cross-tenant", "write"):
        return record
    # "isolated" is about the one column each policy compares with the
    # session; a table scoped by user_id may still accept any tenant_id.
    known = {_squash(c) for c in AXIS_IDENTITY_COLUMNS | tenant_columns}
    # Paired by position: `verify` gives each RLS table one verdict in this
    # order, and two tables can print the same dotted name.
    tables = sorted(
        (t for t in schema.tables if t.rls_enabled), key=lambda t: t.qualified_name
    )
    for table, entry in zip(tables, record["tables"], strict=True):
        policies = {p.name: p for p in table.policies}
        for proof in entry["policies"]:
            if proof["verdict"] == "unverified":
                continue
            pair = cross_tenant_session_identity(
                checked_ast(policies[proof["policy"]], v.mode), set(auth_functions)
            )
            if pair is None:
                continue
            column = pair[0]
            if column not in table.columns:  # qualified: `docs.tenant_id`
                column = column.rsplit(".", 1)[-1]
            proof["tenant_column"] = column
            proof["other_tenant_columns"] = sorted(
                c for c in table.columns if _squash(c) in known and c != column
            )
    return record


def _rule_record(rule: Rule, config: Config, found: list[Violation]) -> dict[str, Any]:
    record: dict[str, Any] = {
        "rule_id": rule.id,
        "title": rule.title,
        "severity": config.severity_overrides.get(rule.id, rule.severity),
    }
    if record["severity"] != rule.severity:
        record["default_severity"] = rule.severity
    if rule.id in config.disable:
        record["status"] = "disabled"
    elif rule.id in _NEEDS_ARTIFACT:
        record["status"] = "not_run"
        record["reason"] = _NEEDS_ARTIFACT[rule.id]
    elif found:
        record["status"] = "findings"
        record["findings"] = [
            {
                "rule_id": v.rule_id,
                "severity": v.severity,
                "location": v.location,
                "message": v.message,
            }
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
    findings: dict[str, list[Violation]],
    verifications: Sequence[Verification],
    anonymous_roles: dict[Mode, set[str] | None],
    tenant_columns: set[str] | frozenset[str],
    auth_functions: set[str] | frozenset[str],
    database: str,
    postgres_version: str,
    schemas_not_scanned: Sequence[str],
    generated_at: datetime,
) -> dict[str, Any]:
    """Assemble the evidence document from analysis already run.

    `findings` is keyed by the rule that reported them, whatever id it stamped
    on them.
    """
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
        "foreign_tables": sorted(f"{t.schema}.{t.name}" for t in schema.foreign_tables),
        "materialized_views": sorted(
            f"{v.schema}.{v.name}" for v in schema.views if v.is_materialized
        ),
        "proofs": [
            _proof_record(v, schema, auth_functions, anonymous_roles, tenant_columns)
            for v in verifications
        ],
        "posture": json.loads(render_report_json(build_report(schema))),
        "rules": [_rule_record(r, config, findings.get(r.id, [])) for r in rules],
    }


def render(attestation: dict[str, Any]) -> str:
    # `default=str`: a TOML date in a custom rule's options is no JSON type.
    # NaN is no JSON at all: a ValueError rather than an unreadable file.
    return json.dumps(
        attestation, indent=2, ensure_ascii=False, default=str, allow_nan=False
    )


def summary_line(attestation: dict[str, Any]) -> str:
    """One line on what was recorded, so a leak is not only in the file."""
    from pgrls._render_common import pluralize

    leaks = sum(p["summary"]["leak"] for p in attestation["proofs"])
    unverified = sum(p["summary"]["unverified"] for p in attestation["proofs"])
    off = len(attestation["rls_disabled_tables"]) + len(attestation["foreign_tables"])
    findings = sum(len(r.get("findings", [])) for r in attestation["rules"])
    unseen = len(attestation["scope"]["schemas_not_scanned"])
    return (
        f"recorded {leaks} {pluralize(leaks, 'leak')} and {unverified} unverified "
        f"across {len(attestation['proofs'])} proof modes, "
        f"{off} {pluralize(off, 'table')} without RLS, "
        f"{unseen} {pluralize(unseen, 'schema')} not scanned, "
        f"{findings} lint {pluralize(findings, 'finding')}."
    )
