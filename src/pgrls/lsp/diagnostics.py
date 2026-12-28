"""The protocol-free core of the pgrls Language Server.

`diagnose(text, config=...)` turns a `.sql` buffer into a list of LSP
`Diagnostic`s. It is a pure function — no `pygls`, no server, no I/O — so it is
unit-testable without an LSP client.

It reuses the exact offline path `pgrls lint --sql-file` runs:

1. `schema_from_sql(text)` builds a `Schema` from the buffer's DDL. A buffer
   that doesn't parse (a normal state mid-keystroke) yields **no** diagnostics
   rather than an error — the editor must not flash a crash while you type.
2. The project's `pgrls.toml` (`config`) is honored the same way the CLI honors
   it: disabled rules don't run, per-rule `allowlist`s apply, `extra_rules`
   load, and `severity_overrides` remap the diagnostic level. So the
   diagnostics are a subset of what `pgrls lint --sql-file` would report **with
   the same config** — never a finding the CLI wouldn't make. Catalog-only rules
   (the `inert_rule_ids("sql")` set — BYPASSRLS roles, triggers, …) can't be
   analyzed from a buffer and are skipped, exactly as the CLI skips them offline.
   A rule that raises on partial mid-edit input is skipped, not propagated.
3. Each finding's logical location (`schema.table[.policy]`) is mapped back to a
   **precise source range** by `pgrls.source_spans`, which `pgrls lint
   --sql-file` shares for its `github` and `sarif` reports (issue #227).
"""
from __future__ import annotations

from dataclasses import replace

from lsprotocol import types as lsp

from pgrls.config import Config
from pgrls.rules import (
    Rule,
    RuleRegistry,
    all_rules,
    default_registry,
    load_extra_rules,
)
from pgrls.schema_sources import (
    SchemaSourceError,
    inert_rule_ids,
    schema_from_sql,
)
from pgrls.source_spans import LineIndex as _LineIndex
from pgrls.source_spans import object_spans
from pgrls.violations import Violation

_SOURCE = "pgrls"
_RULES_DOC = "https://github.com/pgrls/pgrls/blob/main/docs/RULES.md#rule-"

_SEVERITY: dict[str, lsp.DiagnosticSeverity] = {
    "error": lsp.DiagnosticSeverity.Error,
    "warning": lsp.DiagnosticSeverity.Warning,
    "info": lsp.DiagnosticSeverity.Information,
}

# A finding whose object has no `CREATE …` / `ALTER …` statement in the buffer
# (e.g. a rule keyed on a schema-wide object) has no span to underline — anchor
# it at the document start rather than dropping it.
_ZERO_RANGE = lsp.Range(
    start=lsp.Position(line=0, character=0),
    end=lsp.Position(line=0, character=0),
)


def diagnose(text: str, *, config: Config | None = None) -> list[lsp.Diagnostic]:
    """LSP diagnostics for a `.sql` buffer (empty if it doesn't parse).

    `config` is the resolved `pgrls.toml` for the project; when omitted, an
    unconfigured default is used (every rule at its default severity, no
    allowlists) — the shape a plain `pgrls lint --sql-file` produces.
    """
    if config is None:
        config = Config()
    try:
        # Scoped by the project's schemas, as `pgrls lint --sql-file` is.
        schema = schema_from_sql(text, schemas=tuple(config.schemas) or ("public",))
    except (SchemaSourceError, RecursionError):
        # Unparseable mid-edit buffer (or one too deep to walk): publish
        # nothing, don't surface an error.
        return []

    inert = inert_rule_ids("sql")
    overrides = config.severity_overrides
    violations: list[Violation] = []
    for rule in _rules_for(config):
        if rule.id in inert:
            # Catalog-only rule — cannot be analyzed from a SQL buffer; the CLI
            # skips it offline too, so skip it here to keep parity.
            continue
        try:
            found = rule.check(schema, config.rule_options.get(rule.id, {}))
        except Exception:
            # A rule that trips over partial mid-edit DDL must not take down the
            # whole diagnostics pass (or the editor session).
            continue
        # Apply the per-rule severity override exactly as `cli._run_rules` does:
        # keyed on the *running* rule's id, before the level is mapped. Keeping
        # the keying identical (rather than on each violation's `rule_id`) is
        # what makes the diagnostics a faithful subset of `pgrls lint
        # --sql-file` — a custom rule may emit a violation under a foreign id.
        override = overrides.get(rule.id)
        if override is not None:
            found = [replace(v, severity=override) for v in found]
        violations.extend(found)

    span_of = object_spans(text).index()
    index = _LineIndex(text)
    out: list[lsp.Diagnostic] = []
    for v in violations:
        span = span_of(v)
        rng = (
            lsp.Range(
                start=lsp.Position(*index.position(span[0])),
                end=lsp.Position(*index.position(span[1])),
            )
            if span is not None
            else _ZERO_RANGE
        )
        out.append(
            lsp.Diagnostic(
                range=rng,
                message=v.message,
                severity=_SEVERITY.get(v.severity, lsp.DiagnosticSeverity.Error),
                source=_SOURCE,
                code=v.rule_id,
                code_description=lsp.CodeDescription(
                    href=f"{_RULES_DOC}{v.rule_id.lower()}"
                ),
            )
        )
    return out


def _rules_for(config: Config) -> list[Rule]:
    """The rule set to run, honoring `config.disable` / `config.extra_rules`.

    Mirrors `cli._run_rules`'s registry build. A malformed / colliding extra
    rule can't be surfaced as a hard error in an editor, so the bad module is
    skipped and linting proceeds with the built-ins.
    """
    if config.extra_rules:
        registry = RuleRegistry()
        for r in all_rules():
            registry.register(r)
        for r in load_extra_rules(config.extra_rules):
            try:
                registry.register(r)
            except ValueError:
                continue
    else:
        registry = default_registry()
    return list(registry.enabled(disabled_ids=config.disable))


__all__ = ["diagnose"]
