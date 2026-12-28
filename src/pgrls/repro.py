"""Runnable leak reproductions for `pgrls verify --emit-repro`.

A `pgrls verify` LEAK is abstract: "an anonymous session can read a row of
public.docs under policy p." `--emit-repro` turns that proof into something a
developer runs and watches happen — per leaking (table, policy) it writes:

* a self-contained ``.sql`` script (``BEGIN … ROLLBACK``) that recreates a
  throwaway copy of the table from the introspected column types, installs the
  leaking policy verbatim, inserts the counterexample row, drops into an
  anonymous session, and ``SELECT``s the row back — the leak, reproduced and
  then rolled back; and
* a ``test_*.py`` pytest that runs the same steps against ``$DATABASE_URL`` and
  asserts the row is (wrongly) visible — a red test that captures the bug.

The reproduction demonstrates the leak structurally (a ``SELECT`` returns a row
the policy should hide). Counterexample columns the proof pins (verify's
witness) are set to their leak-triggering values; the rest get type-appropriate
placeholders so the script runs. A policy that references other tables/
subqueries, or columns of exotic types, may need a hand-edit — the header says
so.

``--mode cross-tenant`` reproduces the cross-tenant leak instead: the SELECT
runs as a session **authenticated as tenant A** (the JWT-claim GUC the policy's
auth function reads, or a direct ``current_setting('<guc>')``, is set to A) and
the inserted row belongs to a **different tenant B** — which the leaking policy
nonetheless returns. ``--mode anon-write`` runs the INSERT, UPDATE or DELETE an
anonymous session gets through. Every mode runs as a NOSUPERUSER/NOBYPASSRLS runner, so a
*fixed* policy lets nothing through (the reproduction is sound, not an RLS bypass).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass

from pglast import parse_sql
from pglast.ast import A_Const, A_Expr, ColumnRef, FuncCall, Node, String, TypeCast

from pgrls.ast_utils import func_name_parts
from pgrls.diff._z3_compare import cross_tenant_session_identity
from pgrls.fixers._idents import quote_ident
from pgrls.model import Column, Policy, Schema, Table, is_maybe_set, maybe_set_value
from pgrls.verify import (
    DEFAULT_AUTH_FUNCTIONS,
    PolicyProof,
    Verification,
    _anon_reachable_roles,
    _floor_applies,
)

# auth.* stubs so a Supabase-style policy is creatable in a throwaway database;
# under an anonymous session (no JWT GUC set) each returns NULL — exactly the
# state verify proves the leak under.
# `NULLIF(…, '')` so both an unset GUC and an empty one collapse to NULL — the
# anonymous state — without the bare `''::uuid` / `''::jsonb` cast erroring.
_AUTH_STUB = """CREATE SCHEMA IF NOT EXISTS auth;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
CREATE OR REPLACE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('request.jwt.claim.role', true), '') $$;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('request.jwt.claims', true), '')::jsonb $$;"""

_INT_TYPES = frozenset(
    {"smallint", "integer", "int", "int2", "int4", "int8", "bigint", "oid"}
)
_NUM_TYPES = frozenset(
    {"numeric", "decimal", "real", "double precision", "float4", "float8", "money"}
)
_BOOL_TYPES = frozenset({"boolean", "bool"})
_TEXT_TYPES = frozenset(
    {"text", "varchar", "character varying", "char", "character", "bpchar",
     "citext", "name"}
)

# A canonical UUID literal. Z3's symbolic string for a free/don't-care uuid
# column ('!0!', '') never matches, so such a witness value is rejected and a
# placeholder is used instead of an INSERT-crashing ''::uuid.
_UUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)


def _base_type(data_type: str) -> str:
    """Strip length/precision and array suffix: ``varchar(64)[]`` → ``varchar``."""
    t = data_type.strip().lower()
    t = re.sub(r"\[\s*\]", "", t)  # drop array markers
    t = t.split("(", 1)[0].strip()
    return t


def _placeholder(data_type: str) -> str:
    """A type-appropriate literal to satisfy a NOT NULL column the proof does
    not pin. Common types only; anything else falls back to NULL (fine for a
    nullable column; flagged in the header for a NOT NULL exotic type)."""
    if data_type.strip().endswith("]"):
        return "'{}'"  # empty array literal
    t = _base_type(data_type)
    if t in _INT_TYPES or t in _NUM_TYPES:
        return "0"
    if t in _BOOL_TYPES:
        return "false"
    if t == "uuid":
        return "'00000000-0000-0000-0000-000000000000'::uuid"
    if t in {"json", "jsonb"}:
        return "'{}'::" + t
    if t == "date":
        return "current_date"
    if t in {"timestamp", "timestamptz", "timestamp with time zone",
             "timestamp without time zone"}:
        return "now()"
    if t in {"time", "timetz", "time with time zone", "time without time zone"}:
        return "current_time"
    if t in _TEXT_TYPES:
        return "''"
    return "NULL"


def _is_valid_literal(value: str, base_type: str) -> bool:
    """Best-effort check that a *string* witness value is a syntactically valid
    literal for a non-text, non-array column type (arrays are short-circuited by
    the caller). Z3 decodes a free/don't-care String-sorted column to a symbolic
    placeholder (``'!0!'``) or ``''`` that is not a valid ``uuid``/
    ``timestamptz``/``json`` literal; emitting ``'!0!'::uuid`` would crash the
    INSERT before the leak SELECT runs. Conservative — returns True only when
    confident, so anything dubious falls back to a placeholder."""
    if base_type == "uuid":
        return bool(_UUID_RE.match(value))
    if base_type in {"json", "jsonb"}:
        try:
            json.loads(value)
        except (ValueError, TypeError):
            return False
        return True
    if base_type in {"inet", "cidr"}:
        try:
            ipaddress.ip_interface(value)
        except ValueError:
            return False
        return True
    # Numeric/bool columns decode to a python int/bool (not str), so a *string*
    # for one is symbolic; temporal and every other non-text type can't be
    # cheaply validated and Z3's value is symbolic anyway — reject and let the
    # caller substitute a type-appropriate placeholder.
    return False


# Z3's free-String placeholder for a don't-care column ('!0!', '!1!', …). It is
# never a real policy literal, so a witness value of this shape is a column the
# prover did not constrain. (An empty string is NOT treated as a placeholder —
# it can be a load-bearing ``col = ''`` value — so it is emitted verbatim.)
_Z3_PLACEHOLDER = re.compile(r"\A!\d+!\Z")


def _witness_literal(value: object, data_type: str) -> str | None:
    """Render a verify witness value as a SQL literal for a column of
    `data_type`, or ``None`` when the value is a don't-care the prover left
    symbolic (so the caller substitutes a placeholder and flags it). Booleans/
    numbers emit directly; a text value is a quoted string (except Z3's ``!N!``
    placeholder); a non-text string is validated and cast (``'…'::uuid``) or
    rejected rather than emit an INSERT that crashes."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value)
    lit = "'" + s.replace("'", "''") + "'"
    if data_type.strip().endswith("]"):
        # An array column: _base_type strips the '[]', so the text branch below
        # would emit a bare scalar string into an array column (a malformed
        # array literal). Defer to the caller's '{}' placeholder.
        return None
    t = _base_type(data_type)
    if t in _TEXT_TYPES:
        if "\x00" in s:
            # Z3's pick for "not empty" (`body <> ''`). Postgres text cannot
            # hold it, so no policy names it either: any other text will do.
            return _sql_str(s.replace("\x00", "pgrls"))
        return None if _Z3_PLACEHOLDER.match(s) else lit
    if not _is_valid_literal(s, t):
        return None
    return f"{lit}::{t}"


@dataclass(frozen=True)
class ReproArtifact:
    stem: str  # sanitized, policy-inclusive identifier, e.g. "public_docs_p"
    sql: str
    pytest: str
    sql_filename: str  # e.g. "public_docs_p.sql"
    pytest_filename: str  # e.g. "test_public_docs_p.py"


def _column_map(table: Table) -> dict[str, Column]:
    return {c.name: c for c in table.column_details}


def _row_columns(
    table: Table, witness: dict[str, object]
) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """The (column, value-literal) pairs to INSERT: every NOT NULL column plus
    every witness column, witness values winning. Also returns two best-effort
    flags ``build_repro`` surfaces as caveats: ``unpinned`` (witness columns the
    prover left symbolic → a placeholder) and ``null_fallback`` (NOT NULL
    columns of an unrecognized type that got a literal ``NULL`` — the INSERT
    fails only if the type is a NOT NULL domain). ``build_repro`` guarantees a
    non-empty ``column_details`` before this is reached."""
    cols = _column_map(table)
    chosen: dict[str, str] = {}
    unpinned: list[str] = []
    null_fallback: list[str] = []
    for name, col in cols.items():
        if name in witness:
            lit = _witness_literal(witness[name], col.data_type)
            if lit is None:  # symbolic / type-invalid value → placeholder
                chosen[name] = _placeholder(col.data_type)
                unpinned.append(name)
            else:
                chosen[name] = lit
        elif not col.is_nullable:
            ph = _placeholder(col.data_type)
            chosen[name] = ph
            if ph == "NULL":  # unrecognized type → NULL into a NOT NULL column
                null_fallback.append(name)
    # A witness column absent from column_details can't be honored — it's not in
    # the throwaway CREATE TABLE, so emitting it would make the INSERT reference
    # a non-existent column. Drop it; the in-schema pins still characterize the
    # leak. (Unreachable via live introspection — pg_get_expr unqualifies every
    # single-table policy column, so the witness is a subset of column_details —
    # but a guard against a future divergent schema source.)
    ordered = [(n, chosen[n]) for n in cols if n in chosen]
    return ordered, unpinned, null_fallback


def _policy_roles(policy: Policy) -> tuple[str, ...]:
    return policy.roles or ("public",)


def _is_public(role: str) -> bool:
    """True for the PUBLIC pseudo-role. Live introspection renders it as the
    literal ``'PUBLIC'`` (``introspect`` maps polroles OID 0 to ``'PUBLIC'``),
    while hand-built schemas use lowercase ``'public'`` — match either, so a
    real ``TO public`` policy grants ``TO PUBLIC`` and runs as the dedicated
    ``pgrls_repro_runner`` instead of inventing a spurious quoted ``"PUBLIC"``
    role."""
    return role.lower() == "public"


_BUILTIN_AUTH_STUBBED = frozenset({"auth.uid", "auth.role", "auth.jwt"})
_RUNNER_ROLE = "pgrls_repro_runner"
# Schemas we never synthesize a stub in — they already exist with real
# functions in any Postgres (stubbing pg_catalog.now() would both fail to
# CREATE and shadow a builtin).
_NON_STUB_SCHEMAS = frozenset({"pg_catalog", "information_schema"})


def _referenced_function_arities(using_ast: object) -> dict[str, set[int]]:
    """Map each schema-qualified function the policy's USING references to the
    argument counts it is called with (``auth.user_id`` → {0},
    ``auth.has_access(tenant_id)`` → {1}). The reproduction stubs each one with a
    matching arity so a custom helper *not* passed via ``--auth-function`` still
    resolves — otherwise the generated CREATE POLICY fails with
    ``UndefinedFunction`` (and an arg-taking call fails even against a zero-arg
    stub: ``function auth.has_access(uuid) does not exist``)."""
    found: dict[str, set[int]] = {}

    def walk(n: object) -> None:
        if n is None:
            return
        if isinstance(n, (list, tuple)):
            for item in n:
                walk(item)
            return
        if isinstance(n, FuncCall):
            qualified, _ = func_name_parts(n)
            if qualified and "." in qualified:
                found.setdefault(qualified, set()).add(len(n.args or ()))
        if isinstance(n, Node):
            for field_name in n:
                walk(getattr(n, field_name, None))

    walk(using_ast)
    return found


_COMPARISON_OPS = frozenset({"=", "<>", "!=", "<", ">", "<=", ">="})


def _aexpr_operator(node: A_Expr) -> str | None:
    parts = [p.sval for p in (node.name or ()) if isinstance(p, String)]
    return parts[-1] if parts else None


def _funccall_qualified(node: object) -> str | None:
    qualified, _ = func_name_parts(node)
    return qualified if qualified and "." in qualified else None


def _columnref_name(node: object) -> str | None:
    if not isinstance(node, ColumnRef):
        return None
    parts = [f.sval for f in (node.fields or ()) if isinstance(f, String)]
    return parts[-1] if parts else None


def _infer_custom_auth_types(
    using_ast: object, column_types: dict[str, str]
) -> dict[str, str]:
    """Infer a stub return type for each custom auth function from how the
    policy compares it: ``tenant_id = auth.user_id()`` with ``tenant_id uuid``
    → ``auth.user_id`` RETURNS uuid, so the generated CREATE POLICY type-checks
    instead of failing with ``operator does not exist: uuid = text``. Only a
    bare function-vs-column comparison is matched; a cast or more complex shape
    falls back to text (the header caveat covers that residual case)."""
    inferred: dict[str, str] = {}

    def consider(fn_side: object, col_side: object) -> None:
        fn = _funccall_qualified(fn_side)
        col = _columnref_name(col_side)
        if fn and col and col in column_types:
            inferred.setdefault(fn, column_types[col])

    def walk(n: object) -> None:
        if n is None:
            return
        if isinstance(n, (list, tuple)):
            for item in n:
                walk(item)
            return
        if isinstance(n, A_Expr) and _aexpr_operator(n) in _COMPARISON_OPS:
            consider(n.lexpr, n.rexpr)
            consider(n.rexpr, n.lexpr)
        if isinstance(n, Node):
            for field_name in n:
                walk(getattr(n, field_name, None))

    walk(using_ast)
    return inferred


def _custom_auth_stub(
    name: str, return_type: str = "text", n_args: int = 0
) -> str | None:
    """A NULL-returning stub (+ schema USAGE) for an auth function not already
    covered by ``_AUTH_STUB``, so the leaking policy is still creatable.

    Bare builtins (``current_setting``, ``current_user`` …, no schema) and the
    three already in ``_AUTH_STUB`` need none. A schema-qualified custom helper
    (``auth.user_id``) is stubbed to return NULL under an anonymous session.
    `return_type` (inferred from the policy comparison, default ``text``) makes
    the stub's type match the column it is compared to, so ``tenant_id =
    auth.user_id()`` on a uuid column type-checks instead of raising ``operator
    does not exist``. `n_args` ``anyelement`` parameters match the call's arity
    so ``auth.has_access(tenant_id)`` resolves — a zero-arg stub would fail with
    ``function auth.has_access(uuid) does not exist``.
    """
    if "." not in name or name in _BUILTIN_AUTH_STUBBED:
        return None
    schema, _, fn = name.rpartition(".")
    if schema in _NON_STUB_SCHEMAS:
        return None  # pg_catalog / information_schema already exist
    qs = quote_ident(schema)
    cast = "" if return_type == "text" else f"::{return_type}"
    params = ", ".join("anyelement" for _ in range(n_args))
    return (
        f"CREATE SCHEMA IF NOT EXISTS {qs};\n"
        f"GRANT USAGE ON SCHEMA {qs} TO PUBLIC;\n"
        f"CREATE OR REPLACE FUNCTION {qs}.{quote_ident(fn)}({params}) RETURNS "
        f"{return_type} LANGUAGE sql STABLE AS $$ SELECT "
        f"NULLIF(current_setting('request.jwt.claim.sub', true), ''){cast} $$;"
    )


def _custom_auth_functions(auth_functions: set[str]) -> list[str]:
    """The schema-qualified auth functions that need a synthesized stub
    (excluding the auth.* builtins already in `_AUTH_STUB` and catalog-schema
    functions that always exist)."""
    return sorted(
        n
        for n in auth_functions
        if "." in n
        and n not in _BUILTIN_AUTH_STUBBED
        and n.rpartition(".")[0] not in _NON_STUB_SCHEMAS
    )


def _auth_stub_statements(
    table: Table, clauses: object, auth_functions: set[str]
) -> list[str]:
    """The auth schema, and a stub per custom helper `clauses` call."""
    setup = [_AUTH_STUB, "GRANT USAGE ON SCHEMA auth TO PUBLIC;"]
    col_types = {c.name: _base_type(c.data_type) for c in table.column_details}
    inferred_types = _infer_custom_auth_types(clauses, col_types)
    arities = _referenced_function_arities(clauses)
    for fn in _custom_auth_functions(auth_functions):
        for n_args in sorted(arities.get(fn, {0})):
            stub = _custom_auth_stub(fn, inferred_types.get(fn, "text"), n_args)
            if stub:
                setup.append(stub)
    return setup


def _create_role_statement(role: str) -> str:
    return (
        f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = "
        f"{_sql_str(role)}) THEN CREATE ROLE {quote_ident(role)} NOLOGIN "
        f"NOSUPERUSER NOBYPASSRLS; END IF; END $$;"
    )


def _create_table_statement(table: Table, qtbl: str) -> str:
    col_defs = ",\n    ".join(
        f"{quote_ident(c.name)} {c.data_type}" for c in table.column_details
    )
    return f"CREATE TABLE {qtbl} (\n    {col_defs}\n);"


def _common_setup(
    table: Table,
    policy: Policy,
    repro_table: str,
    auth_functions: set[str],
    *,
    for_write: bool = False,
) -> tuple[list[str], str]:
    """The setup statements shared by the anon, cross-tenant, and write
    reproductions — everything up to (but not including) the leak action: the
    auth-function stubs, a NOSUPERUSER/NOBYPASSRLS runner role, the throwaway
    table, its grant, ENABLE/FORCE RLS, and the leaking policy. Returns
    ``(setup, runner)``; each builder appends its own row/INSERT, session
    establishment, and SET ROLE.

    ``for_write`` recreates the *actual* write policy (its effective ``WITH
    CHECK``, or the ``USING`` a ``FOR ALL`` reuses as the new-row check) with an
    ``INSERT`` grant, so the write reproduction's cross-tenant INSERT is decided
    by the real check; the default recreates a ``FOR SELECT`` read policy with a
    ``SELECT`` grant."""
    qtbl = quote_ident(repro_table)
    roles = _policy_roles(policy)
    non_public = [r for r in roles if not _is_public(r)]

    setup = _auth_stub_statements(table, policy.using_ast, auth_functions)

    # Roles are created NOSUPERUSER / NOBYPASSRLS so that, once we SET ROLE into
    # one, FORCE ROW LEVEL SECURITY actually applies — a superuser or BYPASSRLS
    # role would read every row regardless of the policy and make the
    # reproduction unsound (it would "leak" even against a fixed policy).
    runner = non_public[0] if non_public else _RUNNER_ROLE
    roles_to_create = list(non_public) + ([] if non_public else [_RUNNER_ROLE])
    for role in roles_to_create:
        setup.append(_create_role_statement(role))
    # Force the runner non-privileged even if it pre-existed. The IF NOT EXISTS
    # above leaves an already-present role untouched, so a real target role
    # carrying SUPERUSER/BYPASSRLS (e.g. a live `authenticated`) would bypass RLS
    # once we SET ROLE into it and make the reproduction unsound — a *fixed*
    # policy would still "leak". This ALTER is transactional and rolled back with
    # the rest of the setup, so it never persists to the (throwaway) database.
    setup.append(f"ALTER ROLE {quote_ident(runner)} NOSUPERUSER NOBYPASSRLS;")

    setup.append(_create_table_statement(table, qtbl))

    # The runner must hold SELECT; for a PUBLIC policy the PUBLIC grant covers
    # it, otherwise grant the named target role.
    grant_roles = list(roles) if non_public else ["public", _RUNNER_ROLE]
    grant_to = ", ".join(
        "PUBLIC" if _is_public(r) else quote_ident(r) for r in grant_roles
    )
    # The write reproduction needs INSERT (to attempt the cross-tenant write);
    # the read reproductions need SELECT (to observe the leaked row).
    setup.append(
        f"GRANT {'INSERT' if for_write else 'SELECT'} ON {qtbl} TO {grant_to};"
    )
    setup.append(f"ALTER TABLE {qtbl} ENABLE ROW LEVEL SECURITY;")
    setup.append(f"ALTER TABLE {qtbl} FORCE ROW LEVEL SECURITY;")

    to_clause = ", ".join(
        "PUBLIC" if _is_public(r) else quote_ident(r) for r in roles
    )
    if for_write:
        # Recreate the actual write policy so its effective WITH CHECK (or the
        # USING a FOR ALL / FOR UPDATE reuses as the new-row check) decides the
        # cross-tenant INSERT. FOR INSERT takes no USING clause.
        command = (policy.command or "ALL").upper()
        clauses: list[str] = []
        if policy.using_sql and command != "INSERT":
            clauses.append(f"    USING ({policy.using_sql})")
        if policy.with_check_sql:
            clauses.append(f"    WITH CHECK ({policy.with_check_sql})")
        setup.append(
            f"CREATE POLICY {quote_ident(policy.name)} ON {qtbl}\n"
            f"    FOR {command} TO {to_clause}\n" + "\n".join(clauses) + ";"
        )
    else:
        setup.append(
            f"CREATE POLICY {quote_ident(policy.name)} ON {qtbl}\n"
            f"    FOR SELECT TO {to_clause}\n"
            f"    USING ({policy.using_sql});"
        )
    return setup, runner


def _insert_stmt(qtbl: str, row: list[tuple[str, str]]) -> str:
    """The INSERT for a row (or ``DEFAULT VALUES`` when the proof pinned none)."""
    if row:
        cols_sql = ", ".join(quote_ident(n) for n, _ in row)
        vals_sql = ", ".join(v for _, v in row)
        return f"INSERT INTO {qtbl} ({cols_sql}) VALUES ({vals_sql});"
    return f"INSERT INTO {qtbl} DEFAULT VALUES;"


def _insert_row(setup: list[str], qtbl: str, row: list[tuple[str, str]]) -> None:
    """Append the INSERT for the leaking row (or DEFAULT VALUES when empty)."""
    setup.append(_insert_stmt(qtbl, row))


def _leaking_anon_session(
    policy: Policy,
    auth_functions: set[str],
    guc_states: tuple[dict[str, str | None], ...],
) -> tuple[bool, dict[str, str | None]]:
    """Which anonymous session exhibits the leak — `(needs_anon_key, gucs)`.

    Mirrors `prove_anon_isolation`'s order (each login path's inherited-GUC
    state, JWT-less before anon-key) so the reproduction reconstructs the
    session whose witness row it seeds. `needs_anon_key` False means the
    JWT-less session alone leaks; True means the leak needs the role claim
    PostgREST sets. `gucs` are the settings that session inherits (`ALTER
    ROLE`/`ALTER DATABASE … SET`, the server configuration) — the script sets
    them explicitly, since it runs against a throwaway database that has
    none of them.
    """
    from pgrls.diff._z3_compare import _prove_anon_session  # noqa: PLC0415

    states = guc_states or ({},)
    ast = policy.using_ast
    if ast is not None:
        for state in states:
            for anon_key in (False, True):
                verdict, _ = _prove_anon_session(
                    ast, set(auth_functions), anon_jwt=anon_key, set_gucs=state
                )
                if verdict == "leak":
                    return anon_key, dict(state)
    return False, dict(states[0])


_UNCAPTURED_GUC = "REPLACE_ME"


def _anon_session_statements(
    anon_key: bool, gucs: dict[str, str | None]
) -> list[str]:
    """Become an anonymous session: the settings it inherits, then the claims
    of the anon key if it has one."""
    setup: list[str] = []
    if gucs:
        setup.append(
            "-- A real anonymous session INHERITS these settings (ALTER ROLE /"
        )
        setup.append(
            "-- ALTER DATABASE ... SET, or the server configuration); the leak"
        )
        setup.append("-- needs them, and a throwaway database has none.")
        for name, value in sorted(gucs.items()):
            if is_maybe_set(value):
                # The prover could not attribute this GUC to the server, so it
                # modelled the anonymous session with BOTH the value and the
                # null-flag free. Writing any value here would pin it non-NULL
                # and kill an `IS NULL` disjunct the leak may ride on — the
                # emitted script then returned zero rows against a real leak.
                # Leave it unset (which is what a throwaway database gives)
                # and say so.
                setup.append(
                    f"-- NOTE: {name} is readable where pgrls introspected, but"
                )
                setup.append(
                    "-- could not be attributed to the server - it may be that"
                )
                setup.append(
                    "-- connection's own option. Left UNSET here, which is what"
                )
                setup.append(
                    "-- an anonymous caller may well see; if your callers do"
                )
                observed = maybe_set_value(str(value))
                setup.append("-- have it, uncomment the next line:")
                setup.append(
                    f"-- SELECT set_config({_sql_str(name)}, "
                    f"{_sql_str(observed)}, true);"
                )
                continue
            if value is None:
                setup.append(
                    f"-- NOTE: {name} is set at server level but its value was"
                )
                setup.append(
                    "-- not captured (that needs pg_file_settings) - substitute"
                )
                setup.append("-- the value your server uses.")
            setup.append(
                f"SELECT set_config({_sql_str(name)}, "
                f"{_sql_str(_UNCAPTURED_GUC if value is None else str(value))}, true);"
            )
    if anon_key:
        setup.append(
            "-- anon-KEY session: this leak needs the role claim PostgREST sets"
        )
        setup.append("SELECT set_config('request.jwt.claim.role', 'anon', true);")
        setup.append(
            "SELECT set_config('request.jwt.claims', '{\"role\":\"anon\"}', true);"
        )
    else:
        # The JWT-less session leaves the claim GUCs UNSET, which is what a
        # throwaway database already gives. Writing `''` into them would make
        # `current_setting('request.jwt.claim.sub', true) IS NULL` FALSE and
        # kill the very gate the leak rides on — measured: the emitted script
        # returned 0 rows against a live 2-row anonymous read, so the
        # generated pytest failed against a real leak.
        setup.append("-- JWT-less session: the claim GUCs stay UNSET (NULL).")
    return setup


def _build_statements(
    table: Table,
    policy: Policy,
    witness: dict[str, object],
    repro_table: str,
    auth_functions: set[str],
    guc_states: tuple[dict[str, str | None], ...] = ({},),
) -> tuple[list[str], str, list[str], list[str]]:
    """Return (setup_statements, leak_query, unpinned_columns, null_columns) for
    the anonymous-read reproduction. The pytest runs setup then the query in one
    rolled-back transaction; the .sql wraps them in BEGIN/ROLLBACK.
    `unpinned_columns` are witness columns the proof left symbolic; `null_columns`
    are NOT NULL columns of an unrecognized type given a NULL placeholder (the
    caller flags both)."""
    qtbl = quote_ident(repro_table)
    setup, runner = _common_setup(table, policy, repro_table, auth_functions)
    row, unpinned, null_fallback = _row_columns(table, witness)
    _insert_row(setup, qtbl, row)

    # Become the anonymous session that exhibits the leak. The prover models
    # two: the JWT-less connection (every auth function NULL) and the Supabase
    # anon-key caller (`request.jwt.claims = {"role":"anon"}`, so `auth.role()`
    # is 'anon'). A leak only the anon-key session shows — `USING (auth.role()
    # = 'anon')` — would read ZERO rows under the JWT-less script, and the
    # emitted pytest would fail while the leak exists. So re-ask the prover
    # which session leaks and set that session's claims; then switch into the
    # non-superuser runner so FORCE RLS + the policy decide visibility.
    anon_key, gucs = _leaking_anon_session(policy, auth_functions, guc_states)
    setup += _anon_session_statements(anon_key, gucs)
    setup.append(f"SET LOCAL ROLE {quote_ident(runner)};")

    leak_query = f"SELECT * FROM {qtbl};"
    return setup, leak_query, unpinned, null_fallback


# The GUC each auth.* builtin / NULL-stubbed custom helper reads (see
# `_AUTH_STUB` / `_custom_auth_stub`): set it to tenant A and the session
# identity resolves to A. A direct `current_setting('<guc>', …)` identity sets
# its own GUC instead.
_AUTH_IDENTITY_GUC = {
    "auth.uid": "request.jwt.claim.sub",
    "auth.role": "request.jwt.claim.role",
}
_DEFAULT_IDENTITY_GUC = "request.jwt.claim.sub"

# The type a builtin's stub casts its GUC string to (see `_AUTH_STUB`):
# `auth.uid()` → uuid, `auth.jwt()` → jsonb. This cast is the INNERMOST applied
# to the GUC, so the session-tenant A value written to that GUC must be of this
# type — even under an outer `auth.uid()::text` — or the stub raises
# (`'tenant_a'::uuid`) and the leak SELECT crashes before it can leak. Functions
# absent here (auth.role(), a NULL-stubbed custom helper, a direct
# current_setting) cast nothing internally, so the value type is decided by the
# policy's own cast (= the discriminator column type) — see `_identity_value_type`.
_AUTH_IDENTITY_VALUE_TYPE = {
    "auth.uid": "uuid",
    "auth.jwt": "jsonb",
}

# Distinct concrete tenant values per discriminator type-class. A is the
# session's tenant, B (≠ A) the leaking row's. text/exotic share the text pool
# (an exotic type is caveated in the header).
_TENANT_POOL_UUID = (
    "00000000-0000-0000-0000-0000000000a1",
    "00000000-0000-0000-0000-0000000000b2",
    "00000000-0000-0000-0000-0000000000c3",
)
_TENANT_POOL_INT = (1, 2, 3)
_TENANT_POOL_TEXT = ("tenant_a", "tenant_b", "tenant_c")
# jsonb session identities (e.g. auth.jwt()) are set best-effort (caveated);
# distinct valid-JSON literals so the stub's `::jsonb` cast succeeds.
_TENANT_POOL_JSONB = ('{"sub": "tenant_a"}', '{"sub": "tenant_b"}', '{"sub": "tenant_c"}')


def _tenant_pool(data_type: str) -> tuple[object, ...]:
    base = _base_type(data_type)
    if base == "uuid":
        return _TENANT_POOL_UUID
    if base in {"json", "jsonb"}:
        return _TENANT_POOL_JSONB
    if base in _INT_TYPES or base in _NUM_TYPES:
        return _TENANT_POOL_INT
    return _TENANT_POOL_TEXT  # text + best-effort for exotic (caveated)


def _session_a_value(identity_type: str, b_val: object) -> object:
    """A session-tenant A value of `identity_type`, distinct from the row's B.

    The session GUC is cast to `identity_type` by the auth stub (uuid for
    ``auth.uid()``, etc.), so A must be of that type — independent of the
    discriminator COLUMN type that B uses. When the two types coincide (a uuid
    column scoped by ``auth.uid()``), A is drawn from the same pool and forced
    ``!= B`` so the FIXED-policy repro returns zero rows. When they differ, any
    pool value is already distinct from B (a uuid never equals a text 'tenant_b'
    under the policy's typed comparison)."""
    pool = _tenant_pool(identity_type)
    return next((x for x in pool if x != b_val), pool[0])


def _tenant_b_value(data_type: str, pinned: object | None) -> object:
    """The leaking row's tenant B — a value of the discriminator's COLUMN type:
    the proof's pinned value when it fixed one (a hardcoded ``tenant = 'X'``),
    else a pool member. The session's tenant A is synthesized separately by
    ``_session_a_value`` (it follows the auth *identity* type, not the column)
    and forced distinct from B there."""
    pool = _tenant_pool(data_type)
    return pinned if pinned is not None else pool[1]


def _current_setting_guc(node: object) -> str | None:
    """The GUC name in a ``current_setting('<guc>'[, …])`` call, else None.

    Unwraps an outer cast first, so a sort-changing session identity
    (``current_setting('app.tenant_id', true)::bigint`` — the integer/bigint
    tenant scoping ``pgrls generate`` emits, now cross-tenant-verifiable)
    is recognized and its own GUC is set, exactly like the uncast text form.
    """
    if isinstance(node, TypeCast):  # `current_setting(...)::bigint` → unwrap
        return _current_setting_guc(node.arg)
    if not isinstance(node, FuncCall):
        return None
    _, bare = func_name_parts(node)
    if (bare or "").lower() != "current_setting":
        return None
    args = node.args or ()
    if not args:
        return None
    first = args[0]
    if isinstance(first, TypeCast):  # `'app.x'::text` → unwrap the cast
        first = first.arg
    if isinstance(first, A_Const) and isinstance(first.val, String):
        return str(first.val.sval)
    return None


def _identity_value_type(auth_sql: str) -> str | None:
    """The type a fixed stub cast forces the session-identity GUC string to, or
    ``None`` when the discriminator column type should decide it.

    Two cast layers sit between the GUC and the policy's ``column = identity``
    comparison: the auth STUB's internal cast (``auth.uid()`` →
    ``current_setting(...)::uuid`` — innermost, so it dominates) and the
    POLICY's own cast on the auth expression (``current_setting('x', true)::uuid``,
    ``auth.uid()::text``). When the stub casts (``auth.uid()`` → uuid,
    ``auth.jwt()`` → jsonb) the GUC value MUST be that type — a uuid even under
    an outer ``::text`` — or the stub raises before the leak SELECT. Otherwise
    (a direct ``current_setting(...)``, ``auth.role()``, a NULL-stubbed custom
    helper — all plain-text GUCs with no inner cast) the value must satisfy the
    policy's own cast, which is exactly the discriminator column type the
    equality compares to; return ``None`` so the caller uses it."""
    try:
        node = parse_sql(f"SELECT {auth_sql}")[0].stmt.targetList[0].val
    except Exception:  # pragma: no cover - canon SQL always re-parses
        node = None
    if _current_setting_guc(node) is not None:
        return None  # plain-text GUC; the policy's cast (= column type) decides
    qualified = _funccall_qualified(node) or ""
    return _AUTH_IDENTITY_VALUE_TYPE.get(qualified)


def _session_identity_setup(
    auth_sql: str, a_text: str
) -> tuple[list[str], str | None]:
    """Statement(s) making the session-identity auth value evaluate to tenant A.

    The auth.* builtins and the NULL-stubbed custom helpers all read a JWT-claim
    GUC, so the universal lever is to SET that GUC to A; a direct
    ``current_setting('<guc>', …)`` identity sets its own GUC. `a_text` is the
    A value rendered for `_identity_value_type(auth_sql)` (uuid/jsonb/text), so
    the stub's cast (e.g. ``::uuid``) succeeds. Returns ``(statements,
    caveat)`` — `caveat` is non-None for an unusual identity shape (e.g.
    ``auth.jwt()``) the repro sets best-effort."""
    try:
        node = parse_sql(f"SELECT {auth_sql}")[0].stmt.targetList[0].val
    except Exception:  # pragma: no cover - canon SQL always re-parses
        node = None
    guc = _current_setting_guc(node)
    caveat: str | None = None
    if guc is None:
        qualified = _funccall_qualified(node) or ""
        if qualified == "auth.jwt":
            caveat = (
                "the session identity is auth.jwt(); the repro sets "
                "request.jwt.claim.sub best-effort — adjust the claim if the "
                "policy reads a specific JWT field"
            )
        guc = _AUTH_IDENTITY_GUC.get(qualified, _DEFAULT_IDENTITY_GUC)
    return (
        [f"SELECT set_config({_sql_str(guc)}, {_sql_str(a_text)}, true);"],
        caveat,
    )


def _build_cross_tenant_statements(
    table: Table,
    policy: Policy,
    witness: dict[str, object],
    repro_table: str,
    auth_functions: set[str],
    session: tuple[str, str],
) -> tuple[list[str], str, list[str], list[str], str | None]:
    """(setup, leak_query, unpinned, null_columns, identity_caveat) for the
    cross-tenant reproduction. `session` is (discriminator column, session-auth
    SQL). The session is authenticated as tenant A; the inserted row's
    discriminator is tenant B (≠ A) — a *different* tenant's row — which the
    leaking policy nonetheless returns."""
    qtbl = quote_ident(repro_table)
    setup, runner = _common_setup(table, policy, repro_table, auth_functions)
    disc_col, auth_sql = session
    disc = _column_map(table).get(disc_col)
    disc_type = disc.data_type if disc is not None else "text"
    # B is the leaking row's discriminator — synthesized for the COLUMN type so
    # the INSERT is valid. A is the session's tenant — synthesized for the
    # IDENTITY type (what the auth stub casts the GUC to: uuid for auth.uid(),
    # text for current_setting(), …), so the stub's cast doesn't crash before
    # the leak SELECT. The two are kept distinct (same pool → forced !=; cross-
    # type → already !=) so a FIXED policy returns zero rows.
    b_val = _tenant_b_value(disc_type, witness.get(disc_col))
    a_val = _session_a_value(_identity_value_type(auth_sql) or disc_type, b_val)

    # The leaking row: discriminator = tenant B (≠ the session's A) plus the
    # witness's other characterizing columns. Reuse the anon row builder with
    # the discriminator pinned to B.
    row_witness = {k: v for k, v in witness.items() if k != disc_col}
    if disc is not None:
        row_witness[disc_col] = b_val
    row, unpinned, null_fallback = _row_columns(table, row_witness)
    _insert_row(setup, qtbl, row)

    # Become an authenticated session whose tenant is A, then drop into the
    # non-superuser runner so FORCE RLS + the policy decide visibility.
    id_stmts, id_caveat = _session_identity_setup(auth_sql, str(a_val))
    setup.extend(id_stmts)
    setup.append(f"SET LOCAL ROLE {quote_ident(runner)};")

    leak_query = f"SELECT * FROM {qtbl};"
    if disc is None:  # discriminator not in the throwaway table — flag it
        id_caveat = (
            f"discriminator column {disc_col} is not in the table's columns; "
            "the inserted row may not carry a distinct tenant — hand-edit it"
        )
    return setup, leak_query, unpinned, null_fallback, id_caveat


def _build_write_statements(
    table: Table,
    policy: Policy,
    witness: dict[str, object],
    repro_table: str,
    auth_functions: set[str],
    session: tuple[str, str],
) -> tuple[list[str], str, list[str], list[str], str | None]:
    """(setup, leak_query, unpinned, null_columns, identity_caveat) for the WRITE
    reproduction. `session` is (discriminator column, session-auth SQL). The
    session is authenticated as tenant A and attempts to INSERT a row stamped for
    a DIFFERENT tenant B, which the leaking policy's effective ``WITH CHECK``
    admits. The leak signal is the INSERT being *admitted* (no RLS 42501
    rejection) — NOT a returned row: RLS hides ``RETURNING`` even for an admitted
    write, so the pytest observes the write succeeding, not reading it back."""
    qtbl = quote_ident(repro_table)
    setup, runner = _common_setup(
        table, policy, repro_table, auth_functions, for_write=True
    )
    disc_col, auth_sql = session
    disc = _column_map(table).get(disc_col)
    disc_type = disc.data_type if disc is not None else "text"
    # B is the row we try to stamp (synthesized for the COLUMN type so the INSERT
    # parses); A is the session's tenant (synthesized for the IDENTITY type the
    # auth stub casts the GUC to). Kept distinct so a FIXED WITH CHECK rejects it.
    b_val = _tenant_b_value(disc_type, witness.get(disc_col))
    a_val = _session_a_value(_identity_value_type(auth_sql) or disc_type, b_val)

    row_witness = {k: v for k, v in witness.items() if k != disc_col}
    if disc is not None:
        row_witness[disc_col] = b_val
    row, unpinned, null_fallback = _row_columns(table, row_witness)

    # Become an authenticated session whose tenant is A, then drop into the
    # non-superuser runner so FORCE RLS + the policy's WITH CHECK decide whether
    # the cross-tenant INSERT is admitted.
    id_stmts, id_caveat = _session_identity_setup(auth_sql, str(a_val))
    setup.extend(id_stmts)
    setup.append(f"SET LOCAL ROLE {quote_ident(runner)};")

    leak_query = _insert_stmt(qtbl, row)
    if disc is None:
        id_caveat = (
            f"discriminator column {disc_col} is not in the table's columns; "
            "the INSERT may not stamp a distinct tenant — hand-edit it"
        )
    return setup, leak_query, unpinned, null_fallback, id_caveat


def _sql_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _witness_phrase(witness: dict[str, object] | None, mode: str = "anon") -> str:
    if mode == "write":
        if witness is None:
            return (
                "a conditional cross-tenant write — the proof could not isolate a "
                "single row, so the synthesized INSERT may not reproduce it"
            )
        if not witness:
            return "a row stamped for any other tenant can be written"
        pairs = ", ".join(f"{k}={v!r}" for k, v in sorted(witness.items()))
        return f"a row stamped for another tenant with {pairs} can be written"
    if mode == "cross-tenant":
        if witness is None:
            return (
                "a conditional cross-tenant leak — the proof could not isolate a "
                "single characterizing row, so the synthesized row may not trigger it"
            )
        if not witness:
            return "a row of any other tenant is readable"
        pairs = ", ".join(f"{k}={v!r}" for k, v in sorted(witness.items()))
        return f"a row of another tenant with {pairs} is readable"
    if witness is None:
        return (
            "a conditional anonymous-read leak — the proof could not isolate a "
            "single characterizing row, so the synthesized row may not trigger it"
        )
    if not witness:
        return "every row is anonymously readable (unconditional leak)"
    pairs = ", ".join(f"{k}={v!r}" for k, v in sorted(witness.items()))
    return f"a row with {pairs} is anonymously readable"


def _compute_stem(schema: str, table: str, policy: str) -> str:
    """A sanitized, policy-inclusive identifier for the artifact filenames and
    test function — ``public_docs_p``. Non-word runs collapse to ``_``."""
    return (
        re.sub(r"\W+", "_", f"{schema}_{table}_{policy}").strip("_").lower()
        or "repro"
    )


def _one_line(s: str) -> str:
    """Collapse whitespace (incl. newlines) to single spaces for display on a
    single-line ``--`` comment / docstring line — a newline would otherwise
    break out of the SQL header comment."""
    return re.sub(r"\s+", " ", s).strip()


def _doc_safe(s: str) -> str:
    """Escape a value for a triple-double-quoted Python docstring: neutralize
    backslashes and double quotes so an embedded triple-double-quote run (e.g. a
    policy literal containing adjacent quotes) can't terminate the docstring and
    make the generated test invalid Python."""
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _pytest_source(
    *,
    what: str,
    table: Table,
    policy_line: str,
    leak: str,
    filename: str,
    assert_doc: str,
    setup: list[str],
    query: str,
    test_name: str,
    leak_body: str,
) -> str:
    """The generated test: run the setup, then the query, then roll back."""
    setup_repr = "[\n" + "".join(f"    {_py_str(s)},\n" for s in setup) + "]"
    return f'''"""Reproduction of {what} proven by `pgrls verify`.

Table:  {_doc_safe(table.qualified_name)}
{policy_line}
Leak:   {_doc_safe(leak)}

Run against a throwaway Postgres:
    DATABASE_URL=postgresql://... pytest {filename}

{assert_doc}
"""
import os

import psycopg
import pytest

_SETUP = {setup_repr}

_LEAK_QUERY = {_py_str(query)}


@pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"),
    reason="set DATABASE_URL to a throwaway Postgres to run this reproduction",
)
def {test_name}() -> None:
    with psycopg.connect(
        os.environ["DATABASE_URL"], client_encoding="utf8"
    ) as conn:
        with conn.cursor() as cur:
            for stmt in _SETUP:
                cur.execute(stmt)
{leak_body}
'''


def build_repro(
    table: Table,
    policy: Policy,
    witness: dict[str, object] | None,
    auth_functions: set[str] | None = None,
    *,
    stem: str | None = None,
    mode: str = "anon",
    session: tuple[str, str] | None = None,
    guc_states: tuple[dict[str, str | None], ...] = ({},),
) -> ReproArtifact:
    """Build the .sql + pytest reproduction for one leaking (table, policy).

    `witness` is verify's counterexample: a characterizing row, ``{}`` for an
    unconditional leak, or ``None`` for a conditional leak the prover could not
    pin to a single row (the emitted row is then best-effort and the header says
    so). `auth_functions` are the auth-context names (default: the SEC038 set) —
    schema-qualified custom helpers get a synthesized stub so the policy is still
    creatable. `stem` overrides the derived file/test identifier (``emit_repros``
    passes a de-duplicated one when two (table, policy) triples sanitize alike).

    `mode` selects the threat model the reproduction demonstrates. ``"anon"``
    (default): the final SELECT runs as an unauthenticated session. ``"cross-
    tenant"`` (requires `session` = the ``(discriminator column, session-auth
    SQL)`` from `cross_tenant_session_identity`): the session is authenticated as
    tenant A and the inserted row belongs to a *different* tenant B, which the
    leaking policy nonetheless returns. `guc_states` (``"anon"`` only) are the
    inherited-GUC states an anonymous session can arrive in
    (`verify._anon_set_gucs`); the script sets the leaking state explicitly.

    Requires `table.column_details` to be populated — `pgrls verify` always
    supplies it via live introspection. An empty `column_details` cannot
    produce a runnable reproduction (a column-referencing policy would emit a
    CREATE POLICY for a column the throwaway table lacks), so this raises rather
    than silently emit broken SQL; `verify` has no schema source that could
    yield an empty one.
    """
    if not table.column_details:
        raise ValueError(
            "build_repro requires the table's column_details (verify supplies "
            f"them via live introspection); {table.qualified_name} has none, so "
            "a runnable reproduction cannot be synthesized."
        )
    auth = set(auth_functions) if auth_functions is not None else set(DEFAULT_AUTH_FUNCTIONS)
    # Stub every schema-qualified function the policy references, not only those
    # in the anon set: a custom helper (e.g. auth.user_id) the user didn't pass
    # via --auth-function still appears in the CREATE POLICY and must exist in
    # the throwaway database, or it fails with UndefinedFunction.
    stub_auth = auth | set(_referenced_function_arities(policy.using_ast))
    # policy-inclusive so two leaking policies on one table don't collide on
    # filename or test-function name; sanitized to a valid identifier.
    if stem is None:
        stem = _compute_stem(table.schema, table.name, policy.name)
    repro_table = f"repro_{table.name}"

    if mode in ("cross-tenant", "write") and session is None:
        raise ValueError(
            f"build_repro(mode={mode!r}) requires session — the "
            "(discriminator, session-auth SQL) pair from "
            "cross_tenant_session_identity()."
        )
    is_xt = mode == "cross-tenant"
    is_write = mode == "write"
    id_caveat: str | None = None
    if is_write:
        assert session is not None  # the guard above ensures this
        setup, leak_query, unpinned, null_fallback, id_caveat = (
            _build_write_statements(
                table, policy, witness or {}, repro_table, stub_auth, session
            )
        )
    elif is_xt:
        assert session is not None  # the guard above ensures this
        setup, leak_query, unpinned, null_fallback, id_caveat = (
            _build_cross_tenant_statements(
                table, policy, witness or {}, repro_table, stub_auth, session
            )
        )
    else:
        setup, leak_query, unpinned, null_fallback = _build_statements(
            table, policy, witness or {}, repro_table, stub_auth, guc_states
        )

    if is_write:
        kind = "cross-tenant write"
        kind_article = "a"
        test_suffix = "write_leak"
        actor = "authenticated tenant-A"
        session_line = (
            "-- The INSERT runs as a non-superuser session authenticated as tenant\n"
            "-- A and stamps the row for a DIFFERENT tenant — which the policy's\n"
            "-- WITH CHECK should have rejected. Runs in a throwaway database\n"
            "-- (everything is rolled back).\n"
        )
    elif is_xt:
        kind = "cross-tenant"
        kind_article = "a"
        test_suffix = "cross_tenant_leak"
        actor = "authenticated tenant-A"
        session_line = (
            "-- The final SELECT runs as a non-superuser session authenticated as\n"
            "-- tenant A; the row(s) below belong to a DIFFERENT tenant — which RLS\n"
            "-- should have hidden. Runs in a throwaway database (rolled back).\n"
        )
    else:
        kind = "anonymous-read"
        kind_article = "an"
        test_suffix = "anon_leak"
        actor = "anonymous"
        session_line = (
            "-- The final SELECT runs as an anonymous, non-superuser session and\n"
            "-- returns the row(s) below — which RLS should have hidden. Runs in a\n"
            "-- throwaway database (everything is rolled back).\n"
        )

    custom_auth = _custom_auth_functions(stub_auth)
    caveats = (
        "-- Placeholder values are synthesized for columns the proof does not\n"
        "-- pin; a cross-table policy (referencing another table/subquery) may\n"
        "-- need edits.\n"
    )
    if witness is None:
        caveats += (
            "-- NOTE: this is a CONDITIONAL leak — the placeholder row may not\n"
            "-- satisfy the policy predicate; edit the INSERT to a row that does.\n"
        )
    if unpinned:
        cols = ", ".join(unpinned)
        caveats += (
            f"-- NOTE: column(s) {cols} were left symbolic by the proof (a\n"
            "-- don't-care) and use a placeholder. If the SELECT returns no rows\n"
            "-- they are load-bearing — edit the INSERT to a value that leaks.\n"
        )
    if null_fallback:
        ncols = ", ".join(null_fallback)
        caveats += (
            f"-- NOTE: NOT NULL column(s) {ncols} have an unrecognized type and\n"
            "-- use a NULL placeholder; if the type is a NOT NULL domain the INSERT\n"
            "-- will fail — edit it to a valid value.\n"
        )
    if custom_auth:
        stub_desc = (
            "stubbed to read the session tenant (the JWT-claim GUC set above)"
            if is_xt or is_write
            else "stubbed to return NULL"
        )
        caveats += (
            f"-- NOTE: custom auth function(s) {', '.join(custom_auth)} are\n"
            f"-- {stub_desc} (return type inferred from the policy comparison\n"
            "-- where possible); adjust it if CREATE POLICY type-errors.\n"
        )
    if id_caveat:
        caveats += f"-- NOTE: {id_caveat}.\n"
    if is_write:
        policy_clause = (
            f"WITH CHECK ({_one_line(policy.with_check_sql or policy.using_sql or '')})"
        )
    else:
        policy_clause = f"USING ({_one_line(policy.using_sql or '')})"
    header = (
        f"-- pgrls verify --emit-repro: {kind} leak reproduction\n"
        f"-- Table:  {table.qualified_name}\n"
        f"-- Policy: {policy.name}  {policy_clause}\n"
        f"-- Leak:   {_witness_phrase(witness, mode)}\n"
        f"{session_line}"
        f"{caveats}"
    )
    leak_comment = (
        "⇐ LEAK: the INSERT is admitted (WITH CHECK did not reject the "
        "cross-tenant row)"
        if is_write
        else "⇐ LEAK: returns the row"
    )
    sql = (
        header
        + "\nBEGIN;\n\n"
        + "\n".join(setup)
        + f"\n\n{leak_query}  -- {leak_comment}\n\nROLLBACK;\n"
    )

    pytest_filename = f"test_{stem}.py"
    if is_write:
        if witness is None:
            assert_doc = (
                "The test asserts the tenant-A session's INSERT of a tenant-B row is\n"
                "ADMITTED. NOTE: this is a CONDITIONAL leak (see the Leak line above)\n"
                "— the synthesized row may not satisfy the WITH CHECK, so the test can\n"
                "fail until you hand-edit it. Everything is rolled back."
            )
        else:
            assert_doc = (
                "The test asserts the tenant-A session's INSERT of a tenant-B row is\n"
                "ADMITTED — i.e. it PASSES while the leak exists and FAILS once the\n"
                "policy's WITH CHECK is fixed (the INSERT is then rejected). Everything\n"
                "is rolled back."
            )
    elif witness is None:
        # A conditional leak: the synthesized placeholder row may not satisfy the
        # predicate, so the test can fail even though the leak is real. Don't
        # claim the crisp PASSES/FAILS contract (mirrors the .sql header caveat).
        assert_doc = (
            f"The test asserts the {actor} SELECT returns the row. NOTE: this is a\n"
            "CONDITIONAL leak (see the Leak line above) — the synthesized placeholder\n"
            "row may not satisfy the policy, so the test can fail until you hand-edit\n"
            "the INSERT to a leaking row. Everything is rolled back."
        )
    else:
        assert_doc = (
            f"The test asserts the {actor} SELECT returns the row — i.e. it PASSES\n"
            "while the leak exists and FAILS once the policy is fixed. Everything is\n"
            "rolled back."
        )
    if is_write:
        # The write leak signal is the INSERT being ADMITTED — not a returned row
        # (RLS hides RETURNING even for an admitted write). A fixed WITH CHECK
        # rejects the cross-tenant row with SQLSTATE 42501 (InsufficientPrivilege).
        leak_body = (
            "            try:\n"
            "                cur.execute(_LEAK_QUERY)\n"
            "                admitted = cur.rowcount == 1\n"
            "            except psycopg.errors.InsufficientPrivilege:\n"
            "                admitted = False  # WITH CHECK rejected the cross-tenant INSERT\n"
            "        conn.rollback()\n"
            "    assert admitted, (\n"
            '        "cross-tenant write leak did NOT reproduce — the WITH CHECK "\n'
            '        "rejected the tenant-B INSERT (the policy may already be fixed, "\n'
            '        "or the reproduction needs a hand-edit)."\n'
            "    )"
        )
    else:
        leak_body = (
            "            cur.execute(_LEAK_QUERY)\n"
            "            rows = cur.fetchall()\n"
            "        conn.rollback()\n"
            "    assert rows, (\n"
            f'        "{kind} leak did NOT reproduce (0 rows) — the policy may "\n'
            '        "already be fixed, or the reproduction needs a hand-edit."\n'
            "    )"
        )
    pytest = _pytest_source(
        what=f"{kind_article} {kind} RLS leak",
        table=table,
        policy_line=f"Policy: {_doc_safe(policy.name)}  {_doc_safe(policy_clause)}",
        leak=_witness_phrase(witness, mode),
        filename=pytest_filename,
        assert_doc=assert_doc,
        setup=setup,
        query=leak_query,
        test_name=f"test_{stem}_{test_suffix}",
        leak_body=leak_body,
    )
    return ReproArtifact(
        stem=stem,
        sql=sql,
        pytest=pytest,
        sql_filename=f"{stem}.sql",
        pytest_filename=pytest_filename,
    )


_WRITE_VERB = {"INSERT": "inserted", "UPDATE": "updated", "DELETE": "deleted"}


def _write_policy_statement(policy: Policy, qtbl: str) -> str:
    roles = ", ".join(
        "PUBLIC" if _is_public(r) else quote_ident(r) for r in _policy_roles(policy)
    )
    return (
        f"CREATE POLICY {quote_ident(policy.name)} ON {qtbl}"
        + ("" if policy.permissive else " AS RESTRICTIVE")
        + f"\n    FOR {policy.command} TO {roles}"
        + (f"\n    USING ({policy.using_sql})" if policy.using_sql else "")
        + (f"\n    WITH CHECK ({policy.with_check_sql})" if policy.with_check_sql else "")
        + ";"
    )


def build_anon_write_repro(
    table: Table,
    proof: PolicyProof,
    auth_functions: set[str] | None = None,
    *,
    held_roles: frozenset[str] = frozenset({"anon", "PUBLIC"}),
    stem: str | None = None,
) -> ReproArtifact:
    """The .sql + pytest reproduction of one ``anon-write`` leak.

    `proof.path` says how the write gets through. The script recreates the
    policies that let it (an UPDATE may need two) and every restrictive policy
    on the same command that binds them, puts the row to change in the table,
    and runs the command as that anonymous session. `held_roles` are the roles
    whose policies apply to `proof.path.role`."""
    path, command = proof.path, proof.command
    if path is None or command is None:
        raise ValueError("build_anon_write_repro requires a leaking anon-write proof")
    if not table.column_details:
        raise ValueError(
            "build_anon_write_repro requires the table's column_details; "
            f"{table.qualified_name} has none."
        )
    names = {side[0] for side in (path.existing, path.new) if side is not None}
    on_command = [p for p in table.policies if p.command in ("ALL", command)]
    admitting = [p for p in on_command if p.permissive and p.name in names]
    floors = [
        f
        for f in on_command
        if not f.permissive
        and any(_is_public(r) or r in held_roles for r in _policy_roles(f))
    ]
    policies = admitting + floors
    clauses = [(p.using_ast, p.with_check_ast) for p in policies]
    auth = set(auth_functions) if auth_functions is not None else set(DEFAULT_AUTH_FUNCTIONS)
    auth |= set(_referenced_function_arities(clauses))
    if stem is None:
        stem = _compute_stem(table.schema, table.name, f"{proof.policy}_{command}")

    qtbl = quote_ident(f"repro_{table.name}")
    runner = quote_ident(_RUNNER_ROLE)
    named = sorted(
        {r for p in policies for r in _policy_roles(p) if not _is_public(r)}
    )
    setup = _auth_stub_statements(table, clauses, auth)
    setup += [_create_role_statement(r) for r in (_RUNNER_ROLE, *named)]
    setup.append(f"ALTER ROLE {runner} NOSUPERUSER NOBYPASSRLS;")
    # A policy TO a role binds its members, so a membership is enough.
    setup += [
        f"GRANT {quote_ident(r)} TO {runner};" for r in named if r in held_roles
    ]
    setup.append(_create_table_statement(table, qtbl))
    setup.append(f"GRANT {command} ON {qtbl} TO {runner};")

    existing = (path.existing[1] if path.existing else {}) or {}
    new = (path.new[1] if path.new else {}) or {}
    row, unpinned, null_fallback = _row_columns(
        table, new if command == "INSERT" else existing
    )
    if command == "INSERT":
        query = _insert_stmt(qtbl, row)
    else:
        # Before RLS is on, so the row is there whoever owns the table.
        _insert_row(setup, qtbl, row)
        query = f"DELETE FROM {qtbl};"
    if command == "UPDATE":
        written, more, _ = _row_columns(table, new)
        unpinned += [n for n in more if n not in unpinned]
        sets = [(n, v) for n, v in written if n in new] or row[:1] or [
            (table.column_details[0].name, "NULL")
        ]
        assigned = ", ".join(f"{quote_ident(n)} = {v}" for n, v in sets)
        query = f"UPDATE {qtbl} SET {assigned};"
    setup.append(f"ALTER TABLE {qtbl} ENABLE ROW LEVEL SECURITY;")
    setup.append(f"ALTER TABLE {qtbl} FORCE ROW LEVEL SECURITY;")
    setup += [_write_policy_statement(p, qtbl) for p in policies]
    setup += _anon_session_statements(path.anon_key, dict(path.gucs))
    setup.append(f"SET LOCAL ROLE {runner};")

    sides = [side[1] for side in (path.existing, path.new) if side is not None]
    conditional = any(witness is None for witness in sides)
    verb = _WRITE_VERB[command]
    if conditional:
        leak = f"some rows can be anonymously {verb} (no single row characterizes them)"
    elif sides[0]:
        pairs = ", ".join(f"{k}={v!r}" for k, v in sorted(sides[0].items()))
        leak = f"a row with {pairs} can be anonymously {verb}"
    else:
        leak = f"any row can be anonymously {verb}"
    caveats = ""
    if conditional:
        caveats += (
            "-- NOTE: this is a CONDITIONAL leak - the placeholder row may not\n"
            "-- satisfy the policies; edit the values to ones that do.\n"
        )
    if unpinned:
        caveats += (
            f"-- NOTE: column(s) {', '.join(unpinned)} were left symbolic by the\n"
            "-- proof and use a placeholder. If the write is refused they matter:\n"
            "-- edit them to a value that leaks.\n"
        )
    if null_fallback:
        caveats += (
            f"-- NOTE: NOT NULL column(s) {', '.join(null_fallback)} have an\n"
            "-- unrecognized type and use a NULL placeholder.\n"
        )
    uncounted = [
        f.name
        for f in floors
        if not all(_floor_applies(p, f, "anon") for p in admitting)
    ]
    if uncounted:
        caveats += (
            f"-- NOTE: the proof does not count {_one_line(', '.join(uncounted))}, a\n"
            "-- restrictive policy TO other roles than the leaking one; if it refuses\n"
            "-- the write, there is no leak.\n"
        )
    if custom := _custom_auth_functions(auth):
        caveats += (
            f"-- NOTE: custom function(s) {', '.join(custom)} are stubbed to return\n"
            "-- NULL; adjust the return type if CREATE POLICY type-errors.\n"
        )
    policy_line = "Policy: " + ", ".join(_one_line(p.name) for p in policies)
    sql = (
        "-- pgrls verify --emit-repro: anonymous-write leak reproduction\n"
        f"-- Table:  {_one_line(table.qualified_name)}\n"
        f"-- {policy_line}\n"
        f"-- Leak:   {_one_line(leak)}\n"
        f"-- The final {command} runs as an anonymous, non-superuser session and goes\n"
        "-- through. The script grants the table privilege itself: only the policies\n"
        "-- are under test. Runs in a throwaway database (everything is rolled back).\n"
        + caveats
        + "\nBEGIN;\n\n"
        + "\n".join(setup)
        + f"\n\n{query}  -- ⇐ LEAK: goes through (1 row)\n\nROLLBACK;\n"
    )
    doc = (
        f"The test asserts the anonymous {command} goes through. NOTE: this is a\n"
        "CONDITIONAL leak (see the Leak line above) — the placeholder row may not\n"
        "satisfy the policies, so the test can fail until you hand-edit it.\n"
        "Everything is rolled back."
        if conditional
        else f"The test asserts the anonymous {command} goes through — i.e. it PASSES\n"
        "while the leak exists and FAILS once the policies are fixed. Everything is\n"
        "rolled back."
    )
    filename = f"test_{stem}.py"
    return ReproArtifact(
        stem=stem,
        sql=sql,
        pytest=_pytest_source(
            what=f"an anonymous-write ({command}) RLS leak",
            table=table,
            policy_line=_doc_safe(policy_line),
            leak=leak,
            filename=filename,
            assert_doc=doc,
            setup=setup,
            query=query,
            test_name=f"test_{stem}_anon_write_leak",
            leak_body=(
                "            try:\n"
                "                cur.execute(_LEAK_QUERY)\n"
                "                admitted = cur.rowcount == 1\n"
                "            except psycopg.errors.InsufficientPrivilege:\n"
                "                admitted = False  # a policy refused the new row\n"
                "        conn.rollback()\n"
                "    assert admitted, (\n"
                '        "anonymous-write leak did NOT reproduce — the policies may "\n'
                '        "already be fixed, or the reproduction needs a hand-edit."\n'
                "    )"
            ),
        ),
        sql_filename=f"{stem}.sql",
        pytest_filename=filename,
    )


def _emit_anon_write_repros(
    schema: Schema, verification: Verification, auth_functions: set[str] | None
) -> list[ReproArtifact]:
    """One reproduction per command and set of policies that lets it through:
    an UPDATE two policies let through together leaks in both, once."""
    tables = {t.qualified_name: t for t in schema.tables}
    artifacts: list[ReproArtifact] = []
    seen: set[tuple[str, str | None, frozenset[str]]] = set()
    stems: set[str] = set()
    for tv in verification.tables:
        for proof in tv.proofs:
            path = proof.path
            if path is None:  # not a leak, or an exempt role: no policy to show
                continue
            names = frozenset(s[0] for s in (path.existing, path.new) if s is not None)
            key = (tv.qualified_name, proof.command, names)
            if key in seen:
                continue
            seen.add(key)
            table = tables[tv.qualified_name]
            label = f"{proof.policy}_{proof.command}"
            stem = _compute_stem(table.schema, table.name, label)
            if stem in stems:
                stem = _distinct_stem(stem, table, label)
            stems.add(stem)
            artifacts.append(
                build_anon_write_repro(
                    table, proof, auth_functions, stem=stem,
                    held_roles=_anon_reachable_roles(schema, {path.role})[0],
                )
            )
    return artifacts


def _distinct_stem(stem: str, table: Table, label: str) -> str:
    """Distinct (schema, table, policy) triples can sanitize to the same stem
    (e.g. "my-doc" and "my_doc"); disambiguate with a deterministic suffix so
    neither artifact silently overwrites the other on disk."""
    digest = hashlib.sha1(
        f"{table.schema}.{table.name}.{label}".encode()
    ).hexdigest()[:8]
    return f"{stem}_{digest}"


def _py_str(s: str) -> str:
    """Render a SQL statement as a valid Python string literal. ``repr`` always
    produces one (multi-line SQL becomes a single ``\\n``-escaped line), which
    is safe to paste into the generated pytest and runs identically."""
    return repr(s)


def emit_repros(
    schema: Schema,
    verification: Verification,
    auth_functions: set[str] | None = None,
    mode: str = "anon",
    anon_roles: set[str] | None = None,
) -> list[ReproArtifact]:
    """One ReproArtifact per leaking (table, permissive policy) in the run.

    Re-joins the verification verdicts back to the schema's Table/Policy objects
    (which carry the column types + USING SQL the artifacts need).
    `auth_functions` mirrors what `build_verification` used so a custom auth
    helper referenced by a policy is stubbed in the reproduction. `mode` selects
    the threat model (must match the verification's): ``"cross-tenant"`` derives
    each leak's ``(discriminator, session identity)`` and emits a cross-tenant
    reproduction; ``"write"`` derives the session from the write policy's
    ``WITH CHECK`` and emits a cross-tenant-INSERT reproduction (only for
    INSERT-representable ``FOR INSERT`` / ``FOR ALL`` leaks — a ``FOR UPDATE``
    /``DELETE``-only leak is skipped, not mis-reproduced by an INSERT);
    ``"anon"`` (default) emits the anonymous-read reproduction;
    ``"anon-write"`` emits one per command an anonymous session gets through.
    """
    if mode == "anon-write":
        return _emit_anon_write_repros(schema, verification, auth_functions)
    tables = {t.qualified_name: t for t in schema.tables}
    artifacts: list[ReproArtifact] = []
    seen_stems: set[str] = set()
    guc_states: tuple[dict[str, str | None], ...] = ({},)
    if mode == "anon":
        # Imported here, not at module scope: `verify` imports this module.
        from pgrls.verify import _anon_set_gucs  # noqa: PLC0415

        guc_states = _anon_set_gucs(schema, anon_roles)
    for tv in verification.tables:
        if tv.verdict != "leak":
            continue
        table = tables.get(tv.qualified_name)
        if table is None:  # pragma: no cover - verification is built from schema
            continue
        policies = {p.name: p for p in table.policies}
        for proof in tv.proofs:
            if proof.verdict != "leak":
                continue
            policy = policies.get(proof.policy)
            if policy is None:  # pragma: no cover - proof names a real policy
                continue
            session: tuple[str, str] | None = None
            if mode == "cross-tenant":
                # The single scoping pair the prover verified — a LEAK always
                # has exactly one, so this is None only on a (defensive) schema
                # divergence, in which case we skip rather than emit a
                # mislabeled anon repro for a cross-tenant leak.
                session = cross_tenant_session_identity(
                    policy.using_ast, auth_functions
                )
                if session is None:  # pragma: no cover - leak guarantees a pair
                    continue
            elif mode == "write":
                # The write leak is reproduced as an INSERT stamped for tenant B,
                # gated by the WITH CHECK (or the USING a FOR ALL reuses as the
                # new-row check). A FOR UPDATE/DELETE-only leak is not reproduced
                # by an INSERT, so skip it rather than emit a wrong repro.
                command = (policy.command or "ALL").upper()
                if command not in ("INSERT", "ALL"):
                    continue
                session = cross_tenant_session_identity(
                    policy.with_check_ast or policy.using_ast, auth_functions
                )
                if session is None:  # pragma: no cover - leak guarantees a pair
                    continue
            stem = _compute_stem(table.schema, table.name, policy.name)
            if stem in seen_stems:
                stem = _distinct_stem(stem, table, policy.name)
            seen_stems.add(stem)
            artifacts.append(
                build_repro(
                    table,
                    policy,
                    proof.witness,
                    auth_functions,
                    stem=stem,
                    mode=mode,
                    session=session,
                    guc_states=guc_states,
                )
            )
    return artifacts
