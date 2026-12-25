"""pgrls against databases that are not UTF8.

By default psycopg talks to a database in the database's own encoding. For
SQL_ASCII it then returns every name as `bytes`, and LATIN1 cannot carry the
punctuation in pgrls's own SQL — so every command failed on both.
"""
from __future__ import annotations

import ast
from collections.abc import Generator
from pathlib import Path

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
        url = psycopg.conninfo.make_conninfo(pg_url, dbname=name)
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
        "verify",
        "verify --mode cross-tenant",
        "verify --mode write",
        "verify --mode anon-write",
        "verify --mode escalation",
        "verify --mode reachability",
        "verify --probe",
        "attest -o {out}",
    ],
)
def test_every_command_runs(encoded_url: str, command: str, tmp_path: Path) -> None:
    args = command.format(out=tmp_path / "evidence.json").split()
    result = CliRunner().invoke(main, [*args, "--database-url", encoded_url])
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
