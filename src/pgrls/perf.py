"""Runtime PERF — observed sequential scans on RLS-protected tables.

PERF003 and PERF004 reason *statically*: they read the schema and infer
"this RLS predicate column has no usable index, so the planner *will*
sequential-scan." That's a prediction. This module reads what the
database actually did — Postgres's cumulative per-table statistics in
``pg_stat_user_tables`` (``seq_scan``, ``seq_tup_read``, ``idx_scan``,
``n_live_tup``) — and surfaces RLS-enabled tables that are *observed* to
be sequentially scanned in production.

Two things make the observed view worth having on top of the static one:

* It **confirms** a static prediction. A table PERF003 flagged (no index
  for the predicate) that is *also* seq-scanning heavily is a
  high-confidence missing-index candidate, not a maybe.
* It **catches what static analysis can't**. A table PERF003 thought was
  fine (an index exists) that *still* seq-scans heavily means the planner
  isn't using that index — poor selectivity, stale statistics, or a
  predicate shape the index doesn't serve. No amount of schema reading
  finds that; only the runtime counters do.

**Honest scope.** ``pg_stat_user_tables`` counts *every* sequential scan
on a table, not only the ones an RLS policy predicate drove. A reporting
query that legitimately full-scans inflates the same counter. So this is
a *prioritisation* signal — "these RLS tables are doing real sequential
work, look here first" — not proof that RLS is the cause. Attributing a
scan to a specific statement needs ``pg_stat_statements``; ``pgrls perf
--statements`` does exactly that (see ``collect_statements`` /
``top_statements_for``). ``n_live_tup`` is the live-row counter the
cumulative statistics collector maintains — not the planner's estimate,
which is ``pg_class.reltuples`` and is refreshed only by the last
ANALYZE/autovacuum, so run against a database whose statistics are warm
(reset, exercise the workload, ANALYZE, then measure).
"""
from __future__ import annotations

import html
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

import pglast
import psycopg
from psycopg.rows import dict_row

from pgrls._html_common import html_page, resolve_generated_at, to_iso_z
from pgrls._render_common import make_dispatcher, pluralize, render_text_table
from pgrls.ast_utils import extract_range_vars
from pgrls.formatters._common import gfm_inline_code, safe_location
from pgrls.introspect import fold_names, folded_letters
from pgrls.model import Schema

_PERF_CSS = """    tr:nth-child(even) td { background: #0d1117; }
    tr:nth-child(odd) td { background: #161b22; }
    code { background: #161b22; }
  }
  header { margin-bottom: 1.5rem; }
  h1 { font-size: 1.5rem; margin: 0 0 .25rem 0; }
  h2 { font-size: 1.15rem; margin: 1.75rem 0 .5rem; }
  .meta { color: #57606a; font-size: .85rem; }
  .summary { margin: 1rem 0 .5rem; }
  .caveat { color: #57606a; font-size: .85rem; margin: .25rem 0 1rem; }
  .pill { display: inline-block; padding: .15rem .55rem;
           border-radius: 999px; font-size: .85rem;
           border: 1px solid currentColor; }
  .status-confirmed    { color: #cf222e; }
  .status-index-unused { color: #9a6700; }
  table { width: 100%; border-collapse: collapse;
           border: 1px solid #d0d7de; }
  thead th { text-align: left; padding: .5rem .75rem;
              background: #f6f8fa; border-bottom: 1px solid #d0d7de;
              font-weight: 600; }
  tbody td { padding: .5rem .75rem; border-bottom: 1px solid #d0d7de; }
  tbody tr:last-child td { border-bottom: 0; }
  td.num { font-variant-numeric: tabular-nums; text-align: right; }
  code { background: #f6f8fa; padding: .1rem .35rem;
          border-radius: 4px; font: .9em ui-monospace, Menlo, monospace; }"""

__all__ = [
    "ARTIFACT_VERSION",
    "CONFIRMED",
    "DEFAULT_PERF_ARTIFACT_PATH",
    "INDEX_UNUSED",
    "PERF_FORMATS",
    "PerfFinding",
    "PerfReport",
    "PerfThresholds",
    "StatementStat",
    "TableStats",
    "build_perf_report",
    "collect_statements",
    "collect_table_stats",
    "load_perf_artifact",
    "render",
    "top_statements_for",
    "under_seq_scan_pressure",
    "write_perf_artifact",
]

# Classification of a runtime seq-scan finding, by what the static
# analysis said about the same table.
CONFIRMED = "confirmed"  # PERF003 flagged it (no usable index) AND it seq-scans
INDEX_UNUSED = "index-unused"  # PERF003 saw an index, but it seq-scans anyway

# Runtime-stats artifact: a point-in-time `pg_stat_user_tables` snapshot that
# `pgrls perf --snapshot` writes and `pgrls lint --perf` feeds to PERF005.
# Bump on any change to the emitted shape.
ARTIFACT_VERSION = 1
DEFAULT_PERF_ARTIFACT_PATH = ".pgrls-perf.json"


@dataclass(frozen=True)
class TableStats:
    """Point-in-time cumulative statistics for one table.

    Pulled from ``pg_stat_user_tables``. Counters are monotonic since the
    last ``pg_stat_reset()`` (or database start); ``n_live_tup`` is the
    planner's row estimate, not an exact count.
    """

    schema: str
    table: str
    seq_scan: int
    seq_tup_read: int
    idx_scan: int
    n_live_tup: int

    @property
    def qualified_name(self) -> str:
        return f"{self.schema}.{self.table}"

    @property
    def total_scans(self) -> int:
        return self.seq_scan + self.idx_scan

    @property
    def seq_scan_pct(self) -> float:
        """Share of scans that were sequential (0.0 when never scanned)."""
        total = self.total_scans
        return 0.0 if total == 0 else round(100.0 * self.seq_scan / total, 1)

    @property
    def avg_seq_rows(self) -> float:
        """Mean rows read per sequential scan (0.0 when never seq-scanned)."""
        return 0.0 if self.seq_scan == 0 else round(
            self.seq_tup_read / self.seq_scan, 1
        )


@dataclass(frozen=True)
class StatementStat:
    """One normalized statement from ``pg_stat_statements``.

    ``tables`` is the set of ``(schema, relation)`` the statement
    references (schema ``None`` for an unqualified name), parsed from the
    normalized query text. ``total_exec_ms`` / ``mean_exec_ms`` are the
    cumulative / average execution time in milliseconds.
    """

    query: str
    calls: int
    total_exec_ms: float
    mean_exec_ms: float
    rows: int
    tables: frozenset[tuple[str | None, str]]

    def references(self, schema: str, table: str) -> bool:
        """True if this statement touches ``schema.table`` (qualified or not)."""
        return (schema, table) in self.tables or (None, table) in self.tables

    def short_query(self, width: int = 100) -> str:
        """Single-line, length-capped query text for display."""
        flat = " ".join(self.query.split())
        return flat if len(flat) <= width else flat[: width - 1] + "…"


_STATS_SQL = """
SELECT
    schemaname AS schema_name,
    relname AS table_name,
    seq_scan,
    seq_tup_read,
    COALESCE(idx_scan, 0) AS idx_scan,
    COALESCE(n_live_tup, 0) AS n_live_tup
FROM pg_catalog.pg_stat_user_tables
WHERE schemaname = ANY(%s)
"""


def collect_table_stats(
    conn: psycopg.Connection, schemas: list[str]
) -> dict[tuple[str, str], TableStats]:
    """Read ``pg_stat_user_tables`` counters for tables in ``schemas``.

    Returns a ``{(schema, table): TableStats}`` map. Counters that
    Postgres can report as NULL (``idx_scan``, ``n_live_tup`` before any
    activity) are coalesced to 0 so callers never see ``None``.
    """
    out: dict[tuple[str, str], TableStats] = {}
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(_STATS_SQL, (schemas,))
        for row in cur.fetchall():
            ts = TableStats(
                schema=row["schema_name"],
                table=row["table_name"],
                seq_scan=row["seq_scan"],
                seq_tup_read=row["seq_tup_read"],
                idx_scan=row["idx_scan"],
                n_live_tup=row["n_live_tup"],
            )
            out[(ts.schema, ts.table)] = ts
    return out


_STATEMENTS_SQL = """
SELECT query, calls, total_exec_time, mean_exec_time, rows
FROM pg_stat_statements
WHERE query IS NOT NULL
  AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
ORDER BY total_exec_time DESC
LIMIT %s
"""


def _relations_in(query: str) -> frozenset[tuple[str | None, str]]:
    """Parse a normalized statement and return the relations it references.

    Best-effort: a statement ``pg_stat_statements`` normalized into
    something pglast can't parse (truncated, a utility command, a dialect
    quirk) yields no relations rather than raising.
    """
    try:
        parsed = pglast.parse_sql(query)
    except pglast.parser.ParseError:
        return frozenset()
    rels: set[tuple[str | None, str]] = set()
    for raw in parsed:
        rels.update(extract_range_vars(getattr(raw, "stmt", None)))
    return frozenset(rels)


def collect_statements(
    conn: psycopg.Connection,
    *,
    limit: int = 1000,
    on_error: Callable[[str], None] = lambda reason: None,
) -> list[StatementStat] | None:
    """Read ``pg_stat_statements``, parsing each query for referenced tables.

    Returns ``None`` when the extension isn't available — not installed, or
    registered but unreadable (search_path / privileges / a statement this
    database's encoding cannot hold), which `on_error` is told. The caller treats
    ``None`` as "no statement-level data" and degrades to the table-level
    report; an empty list means the extension is present but recorded
    nothing. Ordered by total execution time descending.
    """
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements'"
        )
        if cur.fetchone() is None:
            return None
        try:
            cur.execute(_STATEMENTS_SQL, (limit,))
            rows = cur.fetchall()
        except psycopg.Error as exc:
            conn.rollback()
            on_error(str(exc).partition("\n")[0])
            return None
    folded = folded_letters(conn)
    return [
        StatementStat(
            query=row["query"],
            calls=row["calls"],
            total_exec_ms=row["total_exec_time"],
            mean_exec_ms=row["mean_exec_time"],
            rows=row["rows"],
            tables=_relations_in(fold_names(row["query"], folded)),
        )
        for row in rows
    ]


def write_perf_artifact(
    path: str,
    stats: dict[tuple[str, str], TableStats],
    *,
    generated_at: datetime,
) -> None:
    """Write a runtime-stats snapshot for `pgrls lint --perf` (PERF005).

    `generated_at` must be tz-aware. Rows are sorted for deterministic
    output. The artifact carries the *raw* counters, not computed findings,
    so the rule applies its own thresholds against the live schema (the same
    raw-data-plus-shared-analysis split coverage uses for HYG004).
    """
    rows = sorted(
        (
            {
                "schema": ts.schema,
                "table": ts.table,
                "seq_scan": ts.seq_scan,
                "seq_tup_read": ts.seq_tup_read,
                "idx_scan": ts.idx_scan,
                "n_live_tup": ts.n_live_tup,
            }
            for ts in stats.values()
        ),
        key=lambda r: (r["schema"], r["table"]),
    )
    payload = {
        "pgrls_perf_version": ARTIFACT_VERSION,
        "generated_at": to_iso_z(generated_at),
        "tables": rows,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")


def load_perf_artifact(path: str) -> dict[tuple[str, str], TableStats]:
    """Read and validate a runtime-stats artifact.

    Every malformed-input path funnels to ValueError so the CLI's load
    guard turns it into a clean ToolError, never a traceback.
    """
    with open(path, encoding="utf-8") as fh:
        payload = json.load(fh)
    if not isinstance(payload, dict):
        raise ValueError("perf artifact must be a JSON object")
    version = payload.get("pgrls_perf_version")
    if version != ARTIFACT_VERSION:
        raise ValueError(
            f"unsupported perf artifact version {version!r} "
            f"(expected {ARTIFACT_VERSION})"
        )
    out: dict[tuple[str, str], TableStats] = {}
    try:
        for row in payload.get("tables") or []:
            ts = TableStats(
                schema=row["schema"],
                table=row["table"],
                seq_scan=row["seq_scan"],
                seq_tup_read=row["seq_tup_read"],
                idx_scan=row["idx_scan"],
                n_live_tup=row["n_live_tup"],
            )
            out[(ts.schema, ts.table)] = ts
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"malformed perf artifact: {exc}") from exc
    return out


@dataclass(frozen=True)
class PerfThresholds:
    """When an observed seq-scan is signal, not noise.

    All three gates must pass for a table to become a finding. The
    defaults are deliberately conservative — a false positive (telling an
    operator to add an index that wouldn't help) erodes trust faster than
    a missed one.
    """

    # Below this estimated row count, a sequential scan is cheap and often
    # the plan the planner *should* pick; flagging it would be noise.
    min_live_tup: int = 10_000
    # A handful of sequential scans (startup, a migration, an ad-hoc
    # query) isn't a pattern. Require enough to be a steady-state cost.
    min_seq_scans: int = 50
    # The table must do most of its scanning sequentially; a table that is
    # overwhelmingly index-scanned with a few seq scans is healthy.
    min_seq_pct: float = 50.0


@dataclass(frozen=True)
class PerfFinding:
    """One RLS-enabled table observed to be sequentially scanned."""

    stats: TableStats
    classification: str  # CONFIRMED | INDEX_UNUSED
    severity: str  # "warning" (confirmed) | "info" (index-unused)

    @property
    def location(self) -> str:
        return self.stats.qualified_name


@dataclass(frozen=True)
class PerfReport:
    findings: tuple[PerfFinding, ...]
    # How many RLS-enabled tables had stats and were evaluated against the
    # thresholds (the denominator for "N of M RLS tables").
    rls_tables_considered: int
    thresholds: PerfThresholds = field(default_factory=PerfThresholds)
    # Top pg_stat_statements entries touching a pressured table, when
    # `--statements` collected them. ``None`` = not collected (extension
    # absent or flag off); ``()`` = collected but none reference a pressured
    # table. Set via `top_statements_for` + dataclasses.replace.
    statements: tuple[StatementStat, ...] | None = None

    @property
    def summary(self) -> dict[str, int]:
        return {
            "rls_tables": self.rls_tables_considered,
            "findings": len(self.findings),
            "confirmed": sum(
                1 for f in self.findings if f.classification == CONFIRMED
            ),
            "index_unused": sum(
                1 for f in self.findings if f.classification == INDEX_UNUSED
            ),
        }


def under_seq_scan_pressure(
    ts: TableStats, thresholds: PerfThresholds
) -> bool:
    """True when a table's stats clear every gate in ``thresholds``.

    The single definition of "this seq-scan is signal, not noise", shared
    by ``build_perf_report`` (the ``pgrls perf`` command) and the PERF005
    lint rule so the two never drift.
    """
    # Gate on the RAW seq-scan fraction, not the 1-dp display value
    # `seq_scan_pct`: a table at 49.96% rounds to 50.0 and would clear a
    # min_seq_pct=50.0 gate it is actually below. Same rounding-defeats-the-
    # gate class already fixed for `coverage --fail-under`; keep
    # `seq_scan_pct` rounded for display only.
    seq_pct_raw = (
        0.0 if ts.total_scans == 0
        else 100.0 * ts.seq_scan / ts.total_scans
    )
    return (
        ts.n_live_tup >= thresholds.min_live_tup
        and ts.seq_scan >= thresholds.min_seq_scans
        and seq_pct_raw >= thresholds.min_seq_pct
    )


def build_perf_report(
    schema: Schema,
    stats: dict[tuple[str, str], TableStats],
    *,
    statically_flagged: set[tuple[str, str]],
    thresholds: PerfThresholds | None = None,
) -> PerfReport:
    """Cross-reference runtime stats against RLS-enabled tables.

    A finding is an RLS-enabled table whose stats clear every gate in
    ``thresholds``. Its classification depends on whether PERF003
    statically flagged it (``statically_flagged`` is the set of
    ``(schema, table)`` PERF003 reported, computed by the caller so this
    function stays free of the rule registry): a flagged table that
    seq-scans is ``CONFIRMED`` (warning — a missing index the planner
    wants), an unflagged one is ``INDEX_UNUSED`` (info — an index exists
    but isn't being used). Findings are ranked by ``seq_tup_read``
    (descending) — total rows read sequentially is the real cost.
    """
    # Partitioned tables are a known blind spot: a partitioned *parent*
    # carries the RLS flag but accumulates ~no direct scan counters (queries
    # are planned against the children), while the *children* hold the real
    # counters but don't inherit the parent's ``relrowsecurity`` — so they
    # read as non-RLS here and are skipped. The effect is a possible false
    # negative (a partitioned RLS table's scans go unsurfaced), never a false
    # positive. Per-partition stat aggregation is a planned enhancement.
    thresholds = thresholds or PerfThresholds()
    findings: list[PerfFinding] = []
    considered = 0
    for table in sorted(schema.tables, key=lambda t: t.qualified_name):
        if not table.rls_enabled:
            continue
        ts = stats.get((table.schema, table.name))
        if ts is None:
            # No stats row (table never seen by the stats collector, or
            # outside the scanned schemas) — nothing observed to judge.
            continue
        considered += 1
        if not under_seq_scan_pressure(ts, thresholds):
            continue
        flagged = (table.schema, table.name) in statically_flagged
        findings.append(
            PerfFinding(
                stats=ts,
                classification=CONFIRMED if flagged else INDEX_UNUSED,
                severity="warning" if flagged else "info",
            )
        )
    findings.sort(key=lambda f: f.stats.seq_tup_read, reverse=True)
    return PerfReport(
        findings=tuple(findings),
        rls_tables_considered=considered,
        thresholds=thresholds,
    )


def top_statements_for(
    report: PerfReport,
    statements: list[StatementStat],
    *,
    limit: int = 10,
) -> tuple[StatementStat, ...]:
    """The statements (by total exec time) that touch a pressured table.

    Pure: takes the built report's findings and the collected statements,
    keeps those referencing at least one flagged table, and returns the
    ``limit`` costliest. The caller attaches the result via
    ``dataclasses.replace(report, statements=...)``. This is what turns
    "table X seq-scans" into "*these* queries drive it".
    """
    pressured = {(f.stats.schema, f.stats.table) for f in report.findings}
    touching = [
        s
        for s in statements
        if any(s.references(sch, tbl) for (sch, tbl) in pressured)
    ]
    touching.sort(key=lambda s: s.total_exec_ms, reverse=True)
    return tuple(touching[:limit])


_VERDICT_LABEL = {
    CONFIRMED: "confirmed (no index)",
    INDEX_UNUSED: "index unused",
}

_CAVEAT = (
    "Note: pg_stat_user_tables counts all sequential scans on a table, "
    "not only RLS-driven ones — treat these as tables to investigate "
    "first, ranked by rows read sequentially."
)


def _summary_line(report: PerfReport) -> str:
    s = report.summary
    n = s["findings"]
    noun = pluralize(n, "table")
    return (
        f"{n} of {s['rls_tables']} RLS {pluralize(s['rls_tables'], 'table')} "
        f"under seq-scan pressure ({noun}: {s['confirmed']} confirmed, "
        f"{s['index_unused']} index-unused)."
    )


def render_text(report: PerfReport) -> str:
    if not report.findings:
        if report.rls_tables_considered == 0:
            return (
                "No RLS-enabled tables with statistics in the scanned "
                "schemas."
            )
        return (
            f"No seq-scan pressure on {report.rls_tables_considered} "
            "RLS-enabled table(s) (above the configured thresholds)."
        )
    rows = [
        (
            # `safe_location` keeps the row single-line and the
            # fixed-width columns aligned: a quoted Postgres
            # identifier can legally carry `\n` / `\t` / zero-width
            # chars, which would otherwise split the row. No-op on
            # clean identifiers; mirrors the lint/diff text
            # formatters.
            safe_location(f.stats.qualified_name),
            f"{f.stats.n_live_tup:,}",
            f"{f.stats.seq_scan:,}",
            f"{f.stats.seq_tup_read:,}",
            f"{f.stats.seq_scan_pct}%",
            _VERDICT_LABEL[f.classification],
        )
        for f in report.findings
    ]
    headers = ("TABLE", "ROWS", "SEQ SCANS", "SEQ ROWS READ", "SEQ %", "VERDICT")
    out = render_text_table(headers, rows)
    out.append("")
    out.append(_summary_line(report))
    out.append(_CAVEAT)
    out.extend(_statements_text(report.statements))
    return "\n".join(out)


def _statements_text(statements: tuple[StatementStat, ...] | None) -> list[str]:
    """Text lines for the optional `pg_stat_statements` attribution block."""
    if statements is None:
        return []
    head = ["", "Top statements touching a pressured table (pg_stat_statements):"]
    if not statements:
        return [*head, "  (none reference a flagged table)"]
    for s in statements:
        head.append(
            f"  {s.total_exec_ms:>12,.0f} ms total  {s.mean_exec_ms:>9,.1f} ms mean  "
            f"{s.calls:>9,} calls   {s.short_query()}"
        )
    return head


def render_json(report: PerfReport) -> str:
    payload = {
        "summary": report.summary,
        "thresholds": {
            "min_live_tup": report.thresholds.min_live_tup,
            "min_seq_scans": report.thresholds.min_seq_scans,
            "min_seq_pct": report.thresholds.min_seq_pct,
        },
        "findings": [
            {
                "table": f.stats.qualified_name,
                "schema": f.stats.schema,
                "name": f.stats.table,
                "classification": f.classification,
                "severity": f.severity,
                "n_live_tup": f.stats.n_live_tup,
                "seq_scan": f.stats.seq_scan,
                "seq_tup_read": f.stats.seq_tup_read,
                "idx_scan": f.stats.idx_scan,
                "seq_scan_pct": f.stats.seq_scan_pct,
                "avg_seq_rows": f.stats.avg_seq_rows,
            }
            for f in report.findings
        ],
    }
    if report.statements is not None:
        payload["statements"] = [
            {
                "query": s.query,
                "calls": s.calls,
                "total_exec_ms": round(s.total_exec_ms, 3),
                "mean_exec_ms": round(s.mean_exec_ms, 3),
                "rows": s.rows,
                "tables": sorted(
                    f"{sch}.{tbl}" if sch else tbl for (sch, tbl) in s.tables
                ),
            }
            for s in report.statements
        ]
    # ensure_ascii=False so non-ASCII identifiers (quoted table/policy/
    # role names) stay readable instead of escaped to \uXXXX — matches
    # the lint/sarif/snapshot/explain JSON contract.
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(report: PerfReport) -> str:
    out = [
        "# Runtime RLS seq-scan report",
        "",
        _summary_line(report),
        "",
        f"_{_CAVEAT}_",
        "",
        "| Table | Rows | Seq scans | Seq rows read | Seq % | Verdict |",
        "|---|--:|--:|--:|--:|---|",
    ]
    for f in report.findings:
        # `safe_location` neutralizes newlines / zero-width chars,
        # the `|` -> `\|` escape stops a pipe in a quoted identifier
        # from splitting the cell, and `gfm_inline_code` adds the
        # backtick span (widening the wrapper if the name itself
        # contains backticks). All no-ops on a well-formed
        # `schema.table`, so the existing `` | `public.posts` | ``
        # output is unchanged. Mirrors the lint/diff markdown
        # location cell.
        name = gfm_inline_code(
            safe_location(f.stats.qualified_name).replace("|", "\\|")
        )
        out.append(
            f"| {name} | {f.stats.n_live_tup:,} | "
            f"{f.stats.seq_scan:,} | {f.stats.seq_tup_read:,} | "
            f"{f.stats.seq_scan_pct}% | {_VERDICT_LABEL[f.classification]} |"
        )
    if report.statements is not None:
        out += ["", "## Top statements touching a pressured table", ""]
        if not report.statements:
            out.append("_None of the recorded statements reference a flagged table._")
        else:
            out += [
                "| Total ms | Mean ms | Calls | Query |",
                "|--:|--:|--:|---|",
            ]
            for s in report.statements:
                q = s.short_query().replace("|", "\\|")
                out.append(
                    f"| {s.total_exec_ms:,.0f} | {s.mean_exec_ms:,.1f} | "
                    f"{s.calls:,} | `{q}` |"
                )
    return "\n".join(out) + "\n"


def _statements_html(statements: tuple[StatementStat, ...] | None) -> str:
    """The optional `pg_stat_statements` attribution block (HTML fragment)."""
    if statements is None:
        return ""
    heading = "\n  <h2>Top statements touching a pressured table</h2>"
    if not statements:
        return (
            f'{heading}\n  <p class="caveat">None of the recorded '
            "statements reference a flagged table.</p>"
        )
    rows = "\n".join(
        "      <tr>"
        f'<td class="num">{s.total_exec_ms:,.0f}</td>'
        f'<td class="num">{s.mean_exec_ms:,.1f}</td>'
        f'<td class="num">{s.calls:,}</td>'
        f"<td><code>{html.escape(s.short_query())}</code></td>"
        "</tr>"
        for s in statements
    )
    return (
        f"{heading}\n  <table>\n    <thead>\n      <tr>"
        "<th>Total ms</th><th>Mean ms</th><th>Calls</th><th>Query</th>"
        "</tr>\n    </thead>\n    <tbody>\n"
        f"{rows}\n    </tbody>\n  </table>"
    )


def render_html(
    report: PerfReport,
    *,
    generated_at: datetime | None = None,
) -> str:
    """Standalone HTML seq-scan report.

    Every user-influenced cell is ``html.escape``-d (Postgres identifiers
    can legally contain markup characters). ``generated_at`` must be
    timezone-aware (see ``pgrls._html_common``).
    """
    generated_at = resolve_generated_at(generated_at, caller_name="render_html")
    now = to_iso_z(generated_at)

    if not report.findings:
        empty = (
            "No RLS-enabled tables with statistics in the scanned schemas."
            if report.rls_tables_considered == 0
            else (
                f"No seq-scan pressure on {report.rls_tables_considered} "
                "RLS-enabled table(s) above the configured thresholds."
            )
        )
        rows_html = (
            f'<tr><td colspan="6" class="empty">{html.escape(empty)}</td></tr>'
        )
    else:
        row_lines: list[str] = []
        for f in report.findings:
            state = f.classification
            row_lines.append(
                f'      <tr class="row-{state}">'
                f"<td><code>{html.escape(f.stats.qualified_name)}</code></td>"
                f'<td class="num">{f.stats.n_live_tup:,}</td>'
                f'<td class="num">{f.stats.seq_scan:,}</td>'
                f'<td class="num">{f.stats.seq_tup_read:,}</td>'
                f'<td class="num">{f.stats.seq_scan_pct}%</td>'
                f'<td><span class="pill status-{state}">'
                f"{html.escape(_VERDICT_LABEL[f.classification])}</span></td>"
                "</tr>"
            )
        rows_html = "\n".join(row_lines)

    statements_html = _statements_html(report.statements)

    body = f"""  <table>
    <thead>
      <tr>
        <th>Table</th>
        <th>Rows</th>
        <th>Seq scans</th>
        <th>Seq rows read</th>
        <th>Seq %</th>
        <th>Verdict</th>
      </tr>
    </thead>
    <tbody>
{rows_html}
    </tbody>
  </table>{statements_html}"""

    header_extra = (
        f'    <p class="summary">{html.escape(_summary_line(report))}</p>\n'
        f'    <p class="caveat">{html.escape(_CAVEAT)}</p>'
    )

    return html_page(
        title="pgrls runtime RLS seq-scan report",
        heading="Runtime RLS seq-scan report",
        command="pgrls perf --format html",
        generated_at_iso=html.escape(now),
        extra_css=_PERF_CSS,
        header_extra=header_extra,
        body=body,
    )


render, PERF_FORMATS = make_dispatcher({
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "html": render_html,
})
