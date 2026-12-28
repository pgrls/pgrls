"""`pgrls lint --sql-file` points its github / sarif findings at the source.

Covers the replay that finds the statement defining an object
(`pgrls.source_spans`), the mapping back to each input file, and the two
report formats end to end through the CLI.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from pgrls.cli import main
from pgrls.source_spans import LineIndex, object_spans, with_sources
from pgrls.violations import SourceLocation, Violation

POLICY = "CREATE POLICY p ON t USING (true);\n"


def _v(location: str | None, rule_id: str = "SEC008") -> Violation:
    return Violation(rule_id=rule_id, severity="error", title="t", message="m",
                     location=location)


def _at(sql: str, location: str | None, rule_id: str = "SEC008") -> str | None:
    """The statement a finding on `location` points at."""
    span = object_spans(sql).index()(_v(location, rule_id))
    return None if span is None else sql[slice(*span)]


# --- the statement that defines the object -------------------------------


@pytest.mark.parametrize("sql, location, statement", [
    # A table: its CREATE, whatever alters it before or after.
    ("CREATE TABLE t (id int);\nALTER TABLE t ENABLE ROW LEVEL SECURITY;",
     "public.t", "CREATE TABLE t (id int)"),
    ("ALTER TABLE t ENABLE ROW LEVEL SECURITY;\nCREATE TABLE t (id int);",
     "public.t", "CREATE TABLE t (id int)"),
    # ... or its first ALTER, when that is all there is.
    ("ALTER TABLE t ENABLE ROW LEVEL SECURITY;\nALTER TABLE t ADD c int;",
     "public.t", "ALTER TABLE t ENABLE ROW LEVEL SECURITY"),
    ("CREATE TABLE t AS SELECT 1 AS id;", "public.t", "CREATE TABLE t AS SELECT 1 AS id"),
    ("SELECT 1 AS id INTO t;", "public.t", "SELECT 1 AS id INTO t"),
    # IF NOT EXISTS over a table that is there does nothing.
    ("CREATE TABLE t (id int);\nCREATE TABLE IF NOT EXISTS t (id int, b int);",
     "public.t", "CREATE TABLE t (id int)"),
    # Dropped and made again: the CREATE that stands.
    ("CREATE TABLE t (id int);\nDROP TABLE t;\nCREATE TABLE IF NOT EXISTS t (b int);",
     "public.t", "CREATE TABLE IF NOT EXISTS t (b int)"),
    ("CREATE SCHEMA a;\nCREATE TABLE a.t (id int);\nDROP SCHEMA a CASCADE;\n"
     "CREATE SCHEMA a;\nCREATE TABLE IF NOT EXISTS a.t (b int);",
     "a.t", "CREATE TABLE IF NOT EXISTS a.t (b int)"),
    (POLICY + "DROP POLICY p ON t;\nCREATE POLICY p ON t USING (1 = 1);",
     "public.t.p", "CREATE POLICY p ON t USING (1 = 1)"),
    # DROP names resolve on the search path too.
    ("CREATE SCHEMA a;\nSET search_path TO a;\nCREATE TABLE t (id int);\nDROP TABLE t;\n"
     "CREATE TABLE IF NOT EXISTS t (b int);",
     "a.t", "CREATE TABLE IF NOT EXISTS t (b int)"),
    # Undone by a ROLLBACK: never happened.
    ("CREATE TABLE t (id int);\nBEGIN;\nDROP TABLE t;\nCREATE TABLE t (b int);\nROLLBACK;",
     "public.t", "CREATE TABLE t (id int)"),
    # Renamed: found under the new name, its policies with it.
    ("CREATE TABLE t (id int);\n" + POLICY + "ALTER TABLE t RENAME TO u;",
     "public.u", "CREATE TABLE t (id int)"),
    ("CREATE TABLE t (id int);\n" + POLICY + "ALTER TABLE t RENAME TO u;",
     "public.u.p", POLICY.strip().rstrip(";")),
    (POLICY + "ALTER POLICY p ON t RENAME TO q;", "public.t.q", POLICY.strip().rstrip(";")),
    # An ALTER POLICY that writes a predicate is where the predicate is ...
    ("CREATE POLICY p ON t USING (id = 1);\nALTER POLICY p ON t USING (true);",
     "public.t.p", "ALTER POLICY p ON t USING (true)"),
    ("CREATE POLICY p ON t USING (id = 1);\nALTER POLICY p ON t WITH CHECK (true);",
     "public.t.p", "ALTER POLICY p ON t WITH CHECK (true)"),
    # ... one that changes only its roles is not.
    (POLICY + "ALTER POLICY p ON t TO anon;", "public.t.p", POLICY.strip().rstrip(";")),
    # Anything else on a table falls back to the table.
    ("CREATE TABLE t (id int);", "public.t.other", "CREATE TABLE t (id int)"),
    ("CREATE TABLE t (id int);", "public.elsewhere", None),
    ("CREATE TABLE t (id int);", None, None),
])
def test_the_defining_statement(sql, location, statement):
    assert _at(sql, location) == statement


def test_a_policy_and_a_granted_column_of_one_name():
    sql = ("CREATE TABLE t (email text);\nCREATE POLICY email ON t USING (true);\n"
           "GRANT SELECT (email) ON t TO anon;")
    assert _at(sql, "public.t.email", "SEC045") == "GRANT SELECT (email) ON t TO anon"
    assert _at(sql, "public.t.email", "SEC008") == "CREATE POLICY email ON t USING (true)"


def test_unparseable_sql_has_no_spans():
    assert _at("CREATE TABLE t (", "public.t") is None


def test_line_index_counts_utf16_units():
    index = LineIndex("-- 😀\nX")
    assert index.position(4) == (0, 5)
    assert index.position(5) == (1, 0)


# --- which file, and where in it -----------------------------------------


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # Actions sets it for pgrls's own CI run too.
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _sources(*files: tuple[str, str], locations: list[str]) -> list[SourceLocation | None]:
    for path, text in files:
        if path != "-":
            Path(path).write_bytes(text.encode())
    return [v.source for v in with_sources([_v(x) for x in locations], files)]


def test_each_finding_names_its_own_file(repo):
    assert _sources(
        ("1.sql", "-- one\nCREATE TABLE a (id int);\n"),
        ("2.sql", "\n\nCREATE TABLE b (\n  id int\n);\n"),
        locations=["public.a", "public.b", "public.c"],
    ) == [
        SourceLocation("1.sql", 2, 1, 2, 24),
        SourceLocation("2.sql", 3, 1, 5, 2),
        None,
    ]


def test_columns_after_non_ascii_text_and_crlf_lines(repo):
    (source,) = _sources(
        ("a.sql", "-- é😀\r\n/* 😀 */ CREATE TABLE a (id int)\r\n;"), locations=["public.a"])
    assert source == SourceLocation("a.sql", 2, 10, 2, 33)


def test_an_unterminated_last_statement_ends_in_its_file(repo):
    # `;` opens the next file: the statement still ends where its file does.
    (source,) = _sources(
        ("1.sql", "CREATE TABLE a (id int)\n\n"), ("2.sql", ";\nCREATE TABLE b (id int);"),
        locations=["public.a"])
    assert source == SourceLocation("1.sql", 1, 1, 1, 24)


def test_stdin_has_no_file_to_name(repo):
    (repo / "-").write_text("not what was read")
    assert _sources(("-", "CREATE TABLE a (id int);"), locations=["public.a"]) == [None]
    # Among files, only its own findings go without.
    a, b = _sources(("-", "CREATE TABLE a (id int);"), ("b.sql", "CREATE TABLE b (id int);"),
                    locations=["public.a", "public.b"])
    assert a is None
    assert b == SourceLocation("b.sql", 1, 1, 1, 24)


def test_paths_are_relative_to_the_repository(repo, monkeypatch):
    (repo / "db").mkdir()
    sql = "CREATE TABLE a (id int);"

    def path(given: str) -> str:
        (source,) = _sources((given, sql), locations=["public.a"])
        assert source is not None
        return source.path

    assert path("./db/a.sql") == "db/a.sql"
    assert path(str(repo / "db" / "a.sql")) == "db/a.sql"
    # A step with `working-directory: db`.
    monkeypatch.chdir(repo / "db")
    assert path("a.sql") == "a.sql"
    monkeypatch.setenv("GITHUB_WORKSPACE", str(repo))
    assert path("a.sql") == "db/a.sql"
    # Outside the workspace, the current directory still serves.
    monkeypatch.setenv("GITHUB_WORKSPACE", str(repo / "elsewhere"))
    assert path("a.sql") == "a.sql"
    assert path("../b.sql") == (repo / "b.sql").as_posix()


def test_source_is_not_part_of_a_findings_identity():
    # A baseline, a set or a comparison must not see a moved statement as new.
    here = Violation("R", "error", "t", "m", "public.t", source=SourceLocation("a", 1, 1, 1, 2))
    assert here == Violation("R", "error", "t", "m", "public.t")


# --- the reports ----------------------------------------------------------


@pytest.fixture
def migrations(repo):
    (repo / "001.sql").write_text(
        "CREATE TABLE docs (id int, tenant_id int);\n"
        "ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY p ON docs USING (tenant_id = 1);\n")
    (repo / "002: a,b.sql").write_text(
        "-- loosen\nALTER POLICY p ON docs\n  USING (true);\n")
    return ["--sql-file", "001.sql", "--sql-file", "002: a,b.sql"]


def _lint(*args: str, **kwargs) -> str:
    result = CliRunner().invoke(main, ["lint", *args], **kwargs)
    assert result.exit_code == 1, result.output
    return result.stdout


def test_github_annotations_carry_file_and_lines(migrations):
    out = _lint(*migrations, "--rule", "SEC002", "--rule", "SEC008", "--format", "github")
    assert [line.split(",title=")[0] for line in out.splitlines()] == [
        "::error file=001.sql,line=1,endLine=1",
        "::warning file=002%3A a%2Cb.sql,line=2,endLine=3",
    ]


def test_sarif_results_carry_a_physical_location(migrations):
    (run,) = json.loads(_lint(*migrations, "--rule", "SEC008", "--format", "sarif"))["runs"]
    assert run["columnKind"] == "utf16CodeUnits"
    (result,) = run["results"]
    assert result["locations"] == [{
        "logicalLocations": [{"fullyQualifiedName": "public.docs.p"}],
        "physicalLocation": {
            "artifactLocation": {"uri": "002%3A%20a%2Cb.sql"},
            "region": {"startLine": 2, "startColumn": 1, "endLine": 3, "endColumn": 15},
        },
    }]


def test_sarif_uri_of_a_file_outside_the_repository(repo, monkeypatch):
    (repo / "a.sql").write_text("CREATE TABLE a (id int);")
    (repo / "sub").mkdir()
    monkeypatch.chdir(repo / "sub")
    (run,) = json.loads(_lint("--sql-file", "../a.sql", "--rule", "SEC001",
                              "--format", "sarif"))["runs"]
    (location,) = run["results"][0]["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == (repo / "a.sql").as_uri()


@pytest.mark.parametrize("fmt", ["github", "sarif"])
def test_stdin_reports_are_as_before(repo, fmt):
    out = _lint("--sql-file", "-", "--format", fmt, input="CREATE TABLE a (id int);")
    assert "SEC001" in out
    assert not re.search(r"file=|line=|physicalLocation|columnKind", out)


def test_a_baseline_survives_moving_the_statement(migrations, repo):
    args = [*migrations, "--baseline", "base.json", "--format", "github"]
    assert CliRunner().invoke(main, ["lint", *args]).exit_code == 0
    first = repo / "001.sql"
    first.write_text("\n\n" + first.read_text())
    result = CliRunner().invoke(main, ["lint", *args])
    assert (result.exit_code, result.stdout) == (0, "")


def test_json_keeps_its_keys(migrations):
    # The JSON shape is a public contract.
    findings = json.loads(_lint(*migrations, "--format", "json"))["violations"]
    assert {key for f in findings for key in f} == {
        "rule_id", "severity", "title", "message", "location"}
