"""pgrls against databases that are not UTF8.

By default psycopg talks to a database in the database's own encoding. For
SQL_ASCII it then returns every name as `bytes`, and LATIN1 cannot carry the
punctuation in pgrls's own SQL — so every command failed on both.
"""
from __future__ import annotations

import ast
import json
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
from pgrls.model import Column, Policy, Schema, Table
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
    "create",
    [
        f'CREATE TABLE "{_LONG}" (id int)',
        f'CREATE TABLE t (id int, "{_LONG}" int)',
        f'CREATE TABLE t (id int); CREATE POLICY "{_LONG}" ON t USING (id = 1)',
        f'CREATE TABLE t (id int); CREATE INDEX "{_LONG}" ON t (id)',
        f'CREATE VIEW "{_LONG}" AS SELECT 1 AS a',
        f"CREATE TYPE \"{_LONG}\" AS ENUM ('a'); CREATE TABLE t (kind \"{_LONG}\")",
        f'CREATE FUNCTION "{_LONG}"() RETURNS int LANGUAGE sql SECURITY DEFINER '
        "AS 'SELECT 1'",
    ],
)
def test_a_long_name_no_sql_uses_is_refused_too(win1251: str, create: str) -> None:
    """A UTF8 copy holds the name cut, so `diff` and `pr` took one table for a
    dropped one and an added one, and passed a policy opened to everyone."""
    with psycopg.connect(win1251, client_encoding="utf8", autocommit=True) as conn:
        conn.execute(create)
    for command in (["lint", "--database-url", win1251], ["diff", win1251, win1251],
                    ["pr", win1251, win1251]):
        result = CliRunner().invoke(main, command)
        assert result.exit_code == 2, (command, result.output)
        assert f"longer than 63 bytes in UTF8: '{_LONG}'" in result.output


@pytest.mark.parametrize(
    "command", ["lint", "fix", "report", "matrix --prove", "generate", "verify"]
)
def test_there_need_be_no_public_schema(win1251: str, command: str) -> None:
    name = _LONG[:31]  # 62 bytes in UTF8
    with psycopg.connect(win1251, client_encoding="utf8", autocommit=True) as conn:
        conn.execute("DROP SCHEMA public; CREATE SCHEMA app")
        conn.execute(f'CREATE TABLE app."{name}" (id int, tenant_id int)')
        conn.execute(f'ALTER TABLE app."{name}" ENABLE ROW LEVEL SECURITY')
        conn.execute(f'CREATE POLICY p ON app."{name}" USING (id = 1)')
    result = CliRunner().invoke(
        main, [*command.split(), "--schemas", "app", "--database-url", win1251]
    )
    assert result.exit_code in (0, 1), result.output
    if command != "generate":  # it has a policy, so there is nothing to generate
        assert name in result.output


def test_a_snapshot_with_a_long_name_is_refused(tmp_path: Path) -> None:
    """pgrls 0.16.0 could still read such a database, and write one."""
    snap = tmp_path / "old.json"
    table = Table(schema="public", name=_LONG, rls_enabled=True, force_rls=True, policies=())
    snap.write_text(json.dumps(Schema(tables=(table,), views=()).to_snapshot()))
    for command in (["diff", str(snap), str(snap)], ["pr", str(snap), str(snap)],
                    ["lint", "--snapshot", str(snap)]):
        result = CliRunner().invoke(main, command)
        assert result.exit_code == 2, (command, result.output)
        assert "longer than 63 bytes in UTF8" in result.output


def _orders(table: str, policy: str, using: str, *, folds: bool) -> Schema:
    guard = Policy(
        name=policy, command="ALL", permissive=False, roles=("PUBLIC",),
        using_sql=using, with_check_sql=None,
    )
    return Schema(
        tables=(
            Table(
                schema="public", name=table, rls_enabled=True, force_rls=True,
                policies=(guard,), columns=("id",),
                column_details=(Column(name="id", data_type="integer", is_nullable=True),),
            ),
        ),
        views=(),
        folds_non_ascii=folds,
    )


def _saved(path: Path, schema: Schema) -> str:
    path.write_text(json.dumps(schema.to_snapshot()), encoding="utf-8")
    return str(path)


def test_only_a_server_that_lowercases_says_so_in_its_snapshot() -> None:
    folds, does_not = (_orders("t", "p", "id = 1", folds=f) for f in (True, False))
    assert Schema.from_snapshot(folds.to_snapshot()).folds_non_ascii
    assert "folds_non_ascii" not in does_not.to_snapshot()


@pytest.mark.parametrize(
    ("table", "using"),
    [
        ("заказы", "id = 1"),
        # A name only the policy mentions: its two forms read as two functions.
        ("orders", '"текущий_арендатор"() = 1'),
    ],
)
def test_a_side_that_lowercases_is_not_compared_with_one_that_does_not(
    tmp_path: Path, table: str, using: str
) -> None:
    """The table looked dropped (breaking) and added (safe), exit 0, though its
    policy had been opened to everyone. `--apply` found no such policy to drop."""
    base = _saved(tmp_path / "b.json", _orders(table, "p", using, folds=True))
    head = _saved(tmp_path / "h.json", _orders(table, "p", "true", folds=False))
    script = tmp_path / "m.sql"
    script.write_text("DROP POLICY IF EXISTS p ON Заказы;", encoding="utf-8")
    for command in (["diff", base, head], ["diff", head, base], ["pr", base, head],
                    ["diff", base, "--apply", str(script)]):
        result = CliRunner().invoke(main, command)
        assert result.exit_code == 2, (command, result.output)
        assert "Cannot compare these" in result.output


def test_ascii_names_are_compared_whatever_the_servers(tmp_path: Path) -> None:
    base = _saved(tmp_path / "b.json", _orders("orders", "p", "id = 1", folds=True))
    head = _saved(tmp_path / "h.json", _orders("orders", "p", "true", folds=False))
    script = tmp_path / "m.sql"
    script.write_text("DROP POLICY p ON orders; -- Заказы", encoding="utf-8")
    for rest in ([head], ["--apply", str(script)]):
        result = CliRunner().invoke(main, ["diff", base, *rest])
        assert result.exit_code == 1, result.output
        assert "DANGEROUS" in result.output


@pytest.mark.parametrize("folds", [True, False])
def test_two_alike_servers_are_compared(tmp_path: Path, folds: bool) -> None:
    base = _saved(tmp_path / "b.json", _orders("заказы", "p", "id = 1", folds=folds))
    head = _saved(tmp_path / "h.json", _orders("заказы", "p", "true", folds=folds))
    result = CliRunner().invoke(main, ["diff", base, head])
    assert result.exit_code == 1, result.output
    assert "DANGEROUS" in result.output


def test_a_utf8_snapshot_may_hold_a_long_name_in_a_body(
    pg_url: str, pg_conn, tmp_path: Path
) -> None:
    """Postgres cuts it there as pglast does, and keeps the body as typed."""
    pg_conn.execute("CREATE TABLE orders (id int)")
    pg_conn.execute(
        "CREATE FUNCTION report() RETURNS SETOF int LANGUAGE sql SECURITY DEFINER "
        f"SET search_path = public, pg_temp AS 'SELECT id AS \"{_LONG}\" FROM orders'"
    )
    snap = str(tmp_path / "s.json")
    CliRunner().invoke(main, ["snapshot", "-o", snap, "--database-url", pg_url])
    assert _LONG in Path(snap).read_text(encoding="utf-8")
    assert CliRunner().invoke(main, ["diff", snap, snap]).exit_code == 0
    assert CliRunner().invoke(main, ["lint", "--snapshot", snap]).exit_code in (0, 1)


def test_names_are_found_however_they_are_written() -> None:
    names = pgrls.introspect.non_ascii_names
    assert names("SELECT 'имя' /* имя */ -- имя") == set()
    assert names('SELECT Имя, "a""ж" FROM t') == {"Имя", 'a"ж'}
    assert names('SELECT U&"\\0434\\+000435\\\\"') == {"де\\"}
    assert names("SELECT u&\"!0434!0435\" UESCAPE '!'") == {"де"}
    assert len(names('SELECT U&"\\+110000"')) == 1  # no such character: no crash
    # The two tags are as long as each other, and the inner one is not closed.
    assert names("a := $ж$ x $я$ y $ж$; SELECT Имя") == {"Имя"}
    assert names("$a$ x $ж$ y $a$; SELECT Имя") == {"Имя"}
    assert names("a := $——$ x $№№$ y $——$; SELECT Имя") == {"Имя"}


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
    tagged = "a := $ж$ x $я$ Ü $ж$; SELECT Ü"
    assert fold(tagged, german) == tagged[:-1] + "ü"
    # pglast places tokens in non-ASCII text in quadratic time: 13 s for this.
    body = "PERFORM 1 FROM Übung; -- Prüfung\n" * 4000
    started = time.monotonic()
    assert fold(body, german) == body.replace("Ü", "ü")
    fold(body + "SELECT '$имя$'", german)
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
