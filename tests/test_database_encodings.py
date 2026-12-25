"""pgrls against databases that are not UTF8.

By default psycopg talks to a database in the database's own encoding. For
SQL_ASCII it then returns every name as `bytes`, and LATIN1 cannot carry the
punctuation in pgrls's own SQL — so every command failed on both.
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
import pytest
from click.testing import CliRunner

import pgrls
import pgrls.introspect
from pgrls.cli import main
from pgrls.testing import PgrlsTestClient

_SETUP = """
CREATE TABLE "café" (id int, owner text);
ALTER TABLE "café" ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON "café" USING (owner = current_setting('app.owner', true));
CREATE VIEW v AS SELECT * FROM "café";
CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
"""


@pytest.fixture(scope="module", params=["SQL_ASCII", "LATIN1"])
def encoded_url(pg_url: str, request) -> Generator[str, None, None]:
    name = f"enc_{request.param.lower()}"
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
        admin.execute(
            f"CREATE DATABASE {name} ENCODING '{request.param}' "
            "TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'"
        )
        url = urlsplit(pg_url)._replace(path=f"/{name}").geturl()
        with psycopg.connect(url, client_encoding="utf8") as conn:
            conn.execute(_SETUP)
        yield url
        admin.execute(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.mark.parametrize(
    "command",
    [
        "lint",
        "fix",
        "report",
        "matrix",
        "matrix --prove",
        "snapshot",
        "perf",
        "generate",
        "generate --apply",
        "verify",
        "verify --mode cross-tenant",
        "verify --mode write",
        "verify --mode anon-write",
        "verify --mode escalation",
        "verify --mode reachability",
        "verify --probe",
        "attest -o {out}",
        "diff {url} {url}",
    ],
)
def test_every_command_runs(encoded_url: str, command: str, tmp_path: Path) -> None:
    args = [
        arg.format(out=tmp_path / "evidence.json", url=encoded_url)
        for arg in command.split()
    ]
    if args[0] != "diff":
        args += ["--database-url", encoded_url]
    result = CliRunner().invoke(main, args)
    # 1 is "found something"; 2, or an exception, is pgrls failing.
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert result.exit_code in (0, 1), result.output
    if command in ("lint", "report", "matrix", "snapshot", "verify"):
        assert "café" in result.output or "caf\\u00e9" in result.output


def test_fix_apply_runs(encoded_url: str) -> None:
    result = CliRunner().invoke(
        main, ["fix", "--apply", "--rule", "SEC002", "--database-url", encoded_url]
    )
    assert result.exit_code == 0, result.output
    with psycopg.connect(encoded_url, client_encoding="utf8") as conn:
        [forced] = conn.execute(
            "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'café'"
        ).fetchone()
    assert forced


def test_the_test_client_returns_text(encoded_url: str) -> None:
    with PgrlsTestClient.connect(encoded_url) as client, client.transaction():
        client.seed("public.café", [{"id": 1, "owner": "zoë"}])
        with client.as_role("postgres"):
            assert client.fetchall('SELECT owner FROM "café"') == [{"owner": "zoë"}]


def test_a_name_utf8_would_cut_short_is_refused(pg_url: str) -> None:
    """63 WIN1251 bytes can be 126 in UTF8, and pglast cuts at 63: a definer
    function reading the table was then not traced to it, so `matrix --prove`
    called the leaking table proven."""
    long, policy = "договоры_аренды_нежилых_помещений_архив", "ж" * 60
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute("DROP DATABASE IF EXISTS enc_win1251")
        admin.execute(
            "CREATE DATABASE enc_win1251 ENCODING 'WIN1251' "
            "TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'"
        )
        url = urlsplit(pg_url)._replace(path="/enc_win1251").geturl()
        try:
            with psycopg.connect(url, client_encoding="utf8", autocommit=True) as conn:
                conn.execute("CREATE TABLE t (id int)")
                conn.execute("ALTER TABLE t ENABLE ROW LEVEL SECURITY")
                # A policy's name is never read back out of SQL.
                conn.execute(f'CREATE POLICY "{policy}" ON t USING (id = 1)')
                args = ["report", "--database-url", url]
                assert CliRunner().invoke(main, args).exit_code == 0
                for create in (
                    f'CREATE TABLE "{long}" (id int)',
                    f'ALTER TABLE t RENAME COLUMN id TO "{long}"',
                    f'CREATE SCHEMA other CREATE VIEW "{long}" AS SELECT 1 AS a',
                    f"CREATE FUNCTION \"{long}\"() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                ):
                    with conn.transaction(force_rollback=True):
                        conn.execute(create)
                        with pytest.raises(ValueError, match="encoded in WIN1251.*"):
                            pgrls.introspect.introspect(conn, ["public"])
                conn.execute(f'CREATE TABLE "{long}" (id int)')
                result = CliRunner().invoke(main, args)
                assert result.exit_code == 2
                assert long in result.output
        finally:
            admin.execute("DROP DATABASE enc_win1251 WITH (FORCE)")


def test_names_in_a_body_are_lowercased_as_the_server_does() -> None:
    # The images the suite runs on have no single-byte locale, so the letters
    # a German LATIN1 server reports are given here.
    fold = pgrls.introspect._fold_names
    german = {ord("Ü"): "ü", ord("Ä"): "ä"}
    assert (
        fold("SELECT Ä.x, 'Ü' AS \"Ü\" FROM Überweisungen Ä -- Ü", german)
        == "SELECT ä.x, 'Ü' AS \"Ü\" FROM überweisungen ä -- Ü"
    )
    assert fold("BEGIN PERFORM 1 FROM Übung; END", german).endswith("übung; END")
    assert fold("SELECT 'unterminated Ü", german) == "SELECT 'unterminated Ü"


def test_a_generated_reproduction_runs(encoded_url: str, tmp_path: Path) -> None:
    with psycopg.connect(encoded_url, client_encoding="utf8", autocommit=True) as conn:
        conn.execute("DO $$ BEGIN CREATE ROLE anon; EXCEPTION WHEN OTHERS THEN END $$")
        conn.execute('CREATE TABLE "öffen" (id int, "größe" text)')
        conn.execute('ALTER TABLE "öffen" ENABLE ROW LEVEL SECURITY')
        conn.execute('CREATE POLICY p ON "öffen" TO anon USING ("größe" <> \'zoë\')')
    result = CliRunner().invoke(
        main,
        ["verify", "--emit-repro", str(tmp_path), "--database-url", encoded_url],
    )
    assert result.exit_code == 1, result.output
    [script] = tmp_path.rglob("test_*.py")
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(script)],
        env={**os.environ, "DATABASE_URL": encoded_url},
        capture_output=True,
        text=True,
    )
    assert "1 passed" in run.stdout, run.stdout


def _source_trees() -> Generator[tuple[Path, ast.Module], None, None]:
    root = Path(pgrls.__file__).parent
    for path in sorted(root.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"))


def test_every_connection_asks_for_utf8() -> None:
    missing = [
        f"{path.name}:{node.lineno}"
        for path, tree in _source_trees()
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "psycopg.connect"
        and "client_encoding='utf8'" not in ast.unparse(node)
    ]
    assert missing == []


def test_introspection_sql_is_ascii() -> None:
    # The server converts a query to its own encoding, comments included.
    offending = [
        name
        for name, value in vars(pgrls.introspect).items()
        if name.endswith("_SQL") and isinstance(value, str) and not value.isascii()
    ]
    assert offending == []
