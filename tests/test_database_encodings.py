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
import time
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


@pytest.fixture
def win1251(pg_url: str) -> Generator[str, None, None]:
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute("DROP DATABASE IF EXISTS enc_win1251")
        admin.execute(
            "CREATE DATABASE enc_win1251 ENCODING 'WIN1251' "
            "TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'"
        )
        yield urlsplit(pg_url)._replace(path="/enc_win1251").geturl()
        admin.execute("DROP DATABASE enc_win1251 WITH (FORCE)")


_LONG = "договоры_аренды_нежилых_помещений_архив"  # 39 bytes there, 74 in UTF8


@pytest.mark.parametrize(
    "create",
    [
        f'CREATE POLICY p ON t USING ("{_LONG}" = 1)',
        f'CREATE POLICY p ON t FOR INSERT WITH CHECK ("{_LONG}" = 1)',
        f'CREATE VIEW v AS SELECT "{_LONG}" FROM t',
        f"CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1 FROM \"{_LONG}\"'",
        # In a schema that was not asked for: `matrix` follows those too.
        "CREATE FUNCTION other.f() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS "
        f"'BEGIN RETURN (SELECT 1 FROM \"{_LONG}\"); END'",
        # Names no catalog holds: a CTE cut to the table's name hid the read
        # of it, and two aliases cut alike made `x.id = y.id` always true.
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql IMMUTABLE AS "
        f"'WITH \"{_LONG}\" AS (SELECT 1) SELECT 1'",
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS "
        "'SELECT 1 FROM U&\"" + "".join(f"\\{ord(c):04x}" for c in _LONG) + "\"'",
        f'CREATE POLICY p ON t USING (EXISTS (SELECT FROM t AS "{_LONG}"))',
        f"CREATE POLICY p ON t USING ('a'::\"{_LONG}\" = 'a')",
    ],
)
def test_a_name_pglast_would_cut_short_is_refused(win1251: str, create: str) -> None:
    """pglast cuts a name at 63 bytes of UTF8, this server at 63 of its own. A
    definer function reading such a table was not traced to it, so `matrix
    --prove` called the leaking table proven."""
    with psycopg.connect(win1251, client_encoding="utf8", autocommit=True) as conn:
        conn.execute("SET check_function_bodies = off")
        conn.execute("CREATE SCHEMA other")
        conn.execute(f'CREATE TABLE t (id int, "{_LONG}" int)')
        conn.execute(f"CREATE TYPE \"{_LONG}\" AS ENUM ('a')")
        conn.execute(create)
    result = CliRunner().invoke(main, ["lint", "--database-url", win1251])
    assert result.exit_code == 2
    assert f"longer than 63 bytes in UTF8: '{_LONG}'" in result.output


@pytest.mark.parametrize(
    "command", ["lint", "fix", "report", "matrix --prove", "generate", "verify"]
)
def test_a_long_name_no_sql_uses_is_fine(win1251: str, command: str) -> None:
    # Also: there need be no schema called `public`.
    policy = "ж" * 60
    with psycopg.connect(win1251, client_encoding="utf8", autocommit=True) as conn:
        conn.execute("DROP SCHEMA public; CREATE SCHEMA app")
        conn.execute(f'CREATE TABLE app."{_LONG}" (id int, tenant_id int)')
        conn.execute(f'ALTER TABLE app."{_LONG}" ENABLE ROW LEVEL SECURITY')
        conn.execute(f'CREATE POLICY "{policy}" ON app."{_LONG}" USING (id = 1)')
    result = CliRunner().invoke(
        main, [*command.split(), "--schemas", "app", "--database-url", win1251]
    )
    assert result.exit_code in (0, 1), result.output
    if command != "generate":  # it has a policy, so there is nothing to generate
        assert _LONG in result.output


@pytest.fixture
def long_named(win1251: str) -> str:
    with psycopg.connect(win1251, client_encoding="utf8", autocommit=True) as conn:
        _create_long_named(conn)
    return win1251


def _create_long_named(conn: psycopg.Connection) -> None:
    conn.execute(f'CREATE TABLE "{_LONG}" (id int, tenant_id text)')
    conn.execute(f'ALTER TABLE "{_LONG}" ENABLE ROW LEVEL SECURITY')
    conn.execute(f'ALTER TABLE "{_LONG}" FORCE ROW LEVEL SECURITY')
    conn.execute(f'CREATE POLICY p ON "{_LONG}" USING (tenant_id = \'a\')')


def test_diff_apply_refuses_a_name_its_utf8_database_would_cut(
    long_named: str, tmp_path: Path
) -> None:
    """The rebuilt table had a shorter name, so opening its policy to everyone
    was graded as one table dropped (breaking) and another added (safe)."""
    migration = tmp_path / "open.sql"
    migration.write_text(f'ALTER POLICY p ON "{_LONG}" USING (true);', encoding="utf-8")
    result = CliRunner().invoke(main, ["diff", long_named, "--apply", str(migration)])
    assert result.exit_code == 2
    assert _LONG in result.output


def test_diff_refuses_a_side_that_holds_a_name_cut(
    long_named: str, pg_url: str, pg_conn
) -> None:
    _create_long_named(pg_conn)  # UTF8: Postgres cuts the name, with a notice
    for sides in ((long_named, pg_url), (pg_url, long_named)):
        result = CliRunner().invoke(main, ["diff", *sides])
        assert result.exit_code == 2, result.output
        assert "Cannot compare these" in result.output


def test_diff_compares_long_names_within_one_encoding(long_named: str, tmp_path) -> None:
    base = tmp_path / "base.json"
    CliRunner().invoke(main, ["snapshot", "-o", str(base), "--database-url", long_named])
    with psycopg.connect(long_named, client_encoding="utf8", autocommit=True) as conn:
        conn.execute(f'ALTER POLICY p ON "{_LONG}" USING (true)')
    result = CliRunner().invoke(main, ["diff", str(base), long_named])
    assert result.exit_code == 1, result.output
    assert "DANGEROUS" in result.output


def test_names_in_a_body_are_lowercased_as_the_server_does() -> None:
    # The images the suite runs on have no single-byte locale, so the letters
    # a German LATIN1 server reports are given here.
    fold = pgrls.introspect.fold_names
    german = {ord("Ü"): "ü", ord("Ä"): "ä"}
    assert (
        fold("SELECT Ä.x, 'Ü' AS \"Ü\" FROM Überweisungen Ä -- Ü", german)
        == "SELECT ä.x, 'Ü' AS \"Ü\" FROM überweisungen ä -- Ü"
    )
    assert fold("BEGIN PERFORM 1 FROM Übung; END", german).endswith("übung; END")
    assert fold("SELECT 'unterminated Ü", german) == "SELECT 'unterminated Ü"
    # pglast places tokens in non-ASCII text in quadratic time: 13 s for this.
    body = "PERFORM 1 FROM Übung; -- Prüfung\n" * 4000
    started = time.monotonic()
    assert fold(body, german) == body.replace("Ü", "ü")
    assert time.monotonic() - started < 5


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
