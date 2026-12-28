"""Unit tests for SEC050 — Storage policy not scoped to a bucket.

SEC050 (warning) fires on a permissive ``storage.objects`` policy whose
row-reach clause (USING for SELECT/UPDATE/DELETE/ALL, WITH CHECK for INSERT)
has a non-trivial predicate that does not reference ``bucket_id`` — so it
authorizes object access across every bucket. Literal-``true`` is ceded to
SEC008/SEC006; a restrictive ``bucket_id`` floor keeps it silent; it only
looks at ``storage.objects``.
"""
from __future__ import annotations

import psycopg
import pytest

from pgrls.ast_utils import parse_expr
from pgrls.introspect import introspect
from pgrls.model import Policy, Schema, Table
from pgrls.rules.sec050 import SEC050

_FOLDER = "(storage.foldername(name))[1] = auth.uid()::text"
_BUCKET_FOLDER = (
    "bucket_id = 'avatars' AND (storage.foldername(name))[1] = auth.uid()::text"
)


def _policy(
    using: str | None = None,
    *,
    with_check: str | None = None,
    name: str = "p",
    command: str = "SELECT",
    permissive: bool = True,
    roles: tuple[str, ...] = ("authenticated",),
) -> Policy:
    return Policy(
        name=name,
        command=command,  # type: ignore[arg-type]
        permissive=permissive,
        roles=roles,
        using_sql=using,
        with_check_sql=with_check,
        using_ast=parse_expr(using) if using else None,
        with_check_ast=parse_expr(with_check) if with_check else None,
    )


def _objects(
    *policies: Policy, schema: str = "storage", name: str = "objects"
) -> Table:
    return Table(
        schema=schema,
        name=name,
        rls_enabled=True,
        force_rls=False,
        policies=policies,
        columns=("id", "bucket_id", "name", "owner_id"),
    )


def _check(table: Table, options: dict | None = None) -> list:
    return SEC050().check(Schema(tables=(table,)), options or {})


# --- firing --------------------------------------------------------------


def test_fires_folder_scoped_no_bucket() -> None:
    [v] = _check(_objects(_policy(_FOLDER)))
    assert v.rule_id == "SEC050"
    assert v.severity == "warning"
    assert v.location == "storage.objects.p"
    assert "bucket_id" in v.message
    assert "every bucket" in v.message


def test_fires_owner_scoped_no_bucket() -> None:
    assert (
        len(_check(_objects(_policy("owner_id = auth.uid()", command="ALL"))))
        == 1
    )


def test_fires_insert_with_check_no_bucket() -> None:
    assert (
        len(_check(_objects(_policy(with_check=_FOLDER, command="INSERT"))))
        == 1
    )


def test_fires_when_only_bucket_id_ref_is_another_table_in_subquery() -> None:
    # The single bucket_id reference belongs to an unrelated table inside an
    # EXISTS subquery; storage.objects' own bucket_id is never constrained, so
    # the policy is cross-bucket and must fire. (Regression: the column walker
    # used to descend into sublinks and be fooled by the foreign bucket_id.)
    [v] = _check(
        _objects(_policy("EXISTS (SELECT 1 FROM acl a WHERE a.bucket_id = name)"))
    )
    assert v.location == "storage.objects.p"


def test_fires_all_using_unscoped_even_if_with_check_scopes_bucket() -> None:
    # The USING reads across every bucket even though WITH CHECK scopes the
    # bucket — the read side is the cross-bucket leak.
    assert (
        len(
            _check(
                _objects(
                    _policy(
                        "owner_id = auth.uid()",
                        with_check="bucket_id = 'x'",
                        command="ALL",
                    )
                )
            )
        )
        == 1
    )


# --- not firing ----------------------------------------------------------


def test_silent_bucket_scoped_select() -> None:
    assert _check(_objects(_policy(_BUCKET_FOLDER))) == []


def test_silent_qualified_bucket_ref() -> None:
    assert (
        _check(_objects(_policy("objects.bucket_id = 'x' AND owner_id = auth.uid()")))
        == []
    )


def test_silent_using_true_ceded_to_sec008() -> None:
    assert _check(_objects(_policy("true", roles=("anon",)))) == []


def test_silent_insert_with_check_bucket() -> None:
    assert (
        _check(_objects(_policy(with_check="bucket_id = 'docs'", command="INSERT")))
        == []
    )


def test_silent_restrictive_bucket_floor() -> None:
    # A restrictive bucket_id floor confines the whole table to a bucket.
    assert (
        _check(
            _objects(
                _policy("owner_id = auth.uid()", command="ALL"),
                _policy(
                    "bucket_id = 'docs'",
                    name="floor",
                    permissive=False,
                    command="ALL",
                ),
            )
        )
        == []
    )


def test_silent_restrictive_policy_is_not_a_grant() -> None:
    # SEC050 only flags permissive (access-granting) policies.
    assert _check(_objects(_policy(_FOLDER, name="r", permissive=False))) == []


def test_silent_non_storage_table() -> None:
    assert _check(_objects(_policy(_FOLDER), schema="public", name="documents")) == []


def test_silent_storage_buckets_table() -> None:
    assert _check(_objects(_policy("name = 'x'"), name="buckets")) == []


def test_silent_select_policy_with_unparsed_using() -> None:
    # A SELECT policy whose USING didn't parse → nothing to analyze → silent.
    assert _check(_objects(_policy(None))) == []


def test_offline_without_columns_abstains_loudly() -> None:
    # An offline `--sql-file` that lints only `CREATE POLICY ON storage.objects`
    # (no CREATE TABLE — the table is extension-managed) leaves `columns` empty.
    # bucket_id then can't be resolved to an own column, so no per-policy
    # verdict is possible — a correctly scoped policy must not be flagged.
    # But a SILENT abstain here was a false clean on exactly the Supabase
    # migration input this rule exists for (and it never showed up in
    # `skipped_rules`), so the rule now says so: one info note per table.
    table = Table(
        schema="storage",
        name="objects",
        rls_enabled=True,
        force_rls=False,
        policies=(_policy("bucket_id = 'avatars' AND owner_id = auth.uid()"),),
        columns=(),
    )
    vs = SEC050().check(Schema(tables=(table,)), {})
    assert [(v.severity, v.location) for v in vs] == [("info", "storage.objects")]
    assert "CREATE TABLE storage.objects" in vs[0].message
    # With no policies at all there is nothing to abstain on — stay silent.
    empty = Table(schema="storage", name="objects", rls_enabled=True, force_rls=False, policies=(), columns=())
    assert SEC050().check(Schema(tables=(empty,)), {}) == []


# --- multiple policies + options + metadata ------------------------------


def test_only_the_unscoped_policy_is_reported() -> None:
    vs = _check(
        _objects(
            _policy(_BUCKET_FOLDER, name="scoped"),
            _policy(_FOLDER, name="unscoped"),
        )
    )
    assert [v.location for v in vs] == ["storage.objects.unscoped"]


def test_allowlist_suppresses() -> None:
    assert _check(_objects(_policy(_FOLDER)), {"allowlist": ["storage.objects.p"]}) == []


def test_allowlist_bad_type_raises_typeerror() -> None:
    with pytest.raises(TypeError):
        _check(_objects(_policy(_FOLDER)), {"allowlist": "storage.objects.p"})


def test_metadata() -> None:
    rule = SEC050()
    assert rule.id == "SEC050"
    assert rule.severity == "warning"
    assert rule.title


# --- write side: USING names the bucket, WITH CHECK does not -------------
#
# Each case is checked on Postgres as well: `writes` is what a caller can do
# there with an INSERT, and with an UPDATE ... WHERE, that puts an object in
# another bucket. The rule fires exactly when one of them gets through.

_OWN = "owner_id = 'u'"
_ALL = f"FOR ALL TO authenticated USING (bucket_id = 'a') WITH CHECK ({_OWN})"
_UPD = f"FOR UPDATE TO authenticated USING (bucket_id = 'a') WITH CHECK ({_OWN})"
_READ_A = "FOR SELECT TO authenticated USING (bucket_id = 'a')"
_WRITE_CASES = {
    # name: (policies, writes that get through, policies reported)
    "all": ([_ALL], {"insert"}, ["p0"]),
    "all_other_readable": (
        [_ALL, "FOR SELECT TO authenticated USING (bucket_id = 'b')"],
        {"insert", "update"}, ["p0"],
    ),
    "all_check_names_bucket": (
        [_ALL[:-1] + " AND bucket_id = 'a')"], set(), [],
    ),
    "all_no_check": (["FOR ALL TO authenticated USING (bucket_id = 'a')"], set(), []),
    "all_insert_floor": (
        [_ALL, "AS RESTRICTIVE FOR INSERT TO authenticated WITH CHECK (bucket_id = 'a')"],
        set(), [],
    ),
    "all_floor_reads_only": (
        [_ALL, "AS RESTRICTIVE FOR SELECT TO authenticated USING (bucket_id = 'a')"],
        {"insert"}, ["p0"],
    ),
    "all_floor_check_dropped": (
        [_ALL, f"AS RESTRICTIVE FOR ALL USING (bucket_id = 'a') WITH CHECK ({_OWN})"],
        {"insert"}, ["p0"],
    ),
    "all_floor_other_role": (
        [_ALL, "AS RESTRICTIVE FOR ALL TO anon USING (bucket_id = 'a')"],
        {"insert"}, ["p0"],
    ),
    "update_same_bucket_read": ([_UPD, _READ_A], set(), []),
    "update_no_read": ([_UPD], set(), []),
    "update_public_read": (
        [_UPD, "FOR SELECT USING (true)"], {"update"}, ["p0"],
    ),
    "update_second_bucket_read": (
        [_UPD, _READ_A, "FOR SELECT TO authenticated USING (bucket_id = 'b')"],
        {"update"}, ["p0"],
    ),
    "update_bucket_list_read": (
        [_UPD, "FOR SELECT TO authenticated USING (bucket_id IN ('a', 'b'))"],
        {"update"}, ["p0"],
    ),
    "update_source_not_readable": (
        [_UPD, "FOR SELECT TO authenticated USING (bucket_id = 'b')"], set(), [],
    ),
    "update_read_other_role": (
        [_UPD, _READ_A, "FOR SELECT TO anon USING (bucket_id = 'b')"], set(), [],
    ),
    "update_public_policy_judged_per_role": (
        [
            "FOR UPDATE USING (bucket_id = 'a') WITH CHECK (name = 'n')",
            "FOR SELECT TO authenticated USING (bucket_id IN ('a', 'b'))",
            "AS RESTRICTIVE FOR UPDATE TO authenticated USING (bucket_id = 'a')",
        ],
        set(), [],
    ),
    "update_floor": (
        [_UPD, "FOR SELECT USING (true)", "AS RESTRICTIVE FOR UPDATE USING (bucket_id = 'a')"],
        set(), [],
    ),
    "update_read_floor": (
        [_UPD, "FOR SELECT USING (true)", "AS RESTRICTIVE FOR SELECT USING (bucket_id = 'a')"],
        set(), [],
    ),
    "check_reads_bucket_in_subselect": (
        [
            "FOR ALL TO authenticated USING (bucket_id = 'a') WITH CHECK "
            "(EXISTS (SELECT 1 FROM storage.acl WHERE acl.bucket = objects.bucket_id))"
        ],
        set(), [],
    ),
    "check_reads_whole_row": (
        [
            "FOR ALL TO authenticated USING (bucket_id = 'a') "
            "WITH CHECK (storage.ok(objects.*))"
        ],
        set(), [],
    ),
    "check_false": (
        ["FOR ALL TO authenticated USING (bucket_id = 'a') WITH CHECK (false)"],
        set(), [],
    ),
    "all_restrictive_bars_the_update": (
        ["FOR ALL TO authenticated USING (bucket_id = 'a') WITH CHECK (owner_id = 'u')",
         "FOR SELECT TO authenticated USING (true)",
         "AS RESTRICTIVE FOR UPDATE TO authenticated USING (bucket_id = 'b')"
         " WITH CHECK (owner_id = 'u')"],
        {"insert"}, ["p0"],
    ),
}


@pytest.mark.parametrize("case", _WRITE_CASES)
def test_write_side_matches_postgres(pg_conn: psycopg.Connection, case: str) -> None:
    # Rolled back as a whole: roles outlive the per-test schema reset.
    with pg_conn.transaction(force_rollback=True):
        _check_write_case(pg_conn, case)


def _check_write_case(pg_conn: psycopg.Connection, case: str) -> None:
    policies, writes, reported = _WRITE_CASES[case]
    pg_conn.execute(
        """
        DO $$ DECLARE r text; BEGIN
            FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
                    EXECUTE 'CREATE ROLE ' || r;
                END IF;
            END LOOP;
        END $$;
        CREATE SCHEMA storage;
        CREATE TABLE storage.acl (bucket text);
        INSERT INTO storage.acl VALUES ('a');
        CREATE TABLE storage.objects
            (id int, bucket_id text, name text, owner_id text NOT NULL);
        CREATE FUNCTION storage.ok(storage.objects) RETURNS boolean
            LANGUAGE sql STABLE AS $$ SELECT $1.bucket_id = 'a' $$;
        INSERT INTO storage.objects VALUES (1, 'a', 'n', 'u');
        ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
        GRANT USAGE ON SCHEMA storage TO authenticated;
        GRANT ALL ON ALL TABLES IN SCHEMA storage TO authenticated;
        """
    )
    for i, policy in enumerate(policies):
        pg_conn.execute(f"CREATE POLICY p{i} ON storage.objects {policy}".encode())
    through = set()
    for name, statement in (
        ("insert", "INSERT INTO storage.objects VALUES (2, 'b', 'n', 'u')"),
        ("update", "UPDATE storage.objects SET bucket_id = 'b' WHERE id = 1"),
    ):
        with pg_conn.transaction(force_rollback=True):
            pg_conn.execute("SET LOCAL ROLE authenticated")
            try:
                with pg_conn.transaction():
                    if pg_conn.execute(statement.encode()).rowcount:
                        through.add(name)
            except psycopg.errors.InsufficientPrivilege:
                pass
    assert through == writes
    found = [
        v for v in SEC050().check(introspect(pg_conn, schemas=["storage"]), {})
        if "names the bucket in USING" in v.message
    ]
    assert [v.location for v in found] == [f"storage.objects.{p}" for p in reported]
    for v in found:
        assert ("INSERT an object" in v.message) == ("insert" in writes)
        assert ("with an UPDATE" in v.message) == ("update" in writes)


def test_write_side_abstains_when_the_buckets_are_not_known() -> None:
    # The read policy names buckets, but not which: it may be the same one.
    read = "bucket_id = current_setting('app.bucket')"
    update = _policy("bucket_id = 'a'", with_check=_OWN, command="UPDATE")
    assert _check(_objects(update, _policy(read, name="r"))) == []


def test_write_side_check_true_is_left_to_sec020() -> None:
    assert _check(_objects(_policy("bucket_id = 'a'", with_check="true", command="ALL"))) == []


def test_write_side_message_and_allowlist() -> None:
    policy = _policy("bucket_id = 'a'", with_check=_OWN, command="ALL")
    [v] = _check(_objects(policy))
    assert v.severity == "warning"
    assert "INSERT an object into any bucket" in v.message
    assert "WITH CHECK" in v.message
    assert _check(_objects(policy), {"allowlist": ["storage.objects.p"]}) == []


def test_write_side_reads_offline_in_lists() -> None:
    # `IN (...)` as written in a migration, before pg_get_expr normalises it.
    update = _policy("bucket_id IN ('a', 'b')", with_check=_OWN, command="UPDATE")
    assert _check(_objects(update, _policy("bucket_id = 'b'", name="r"))) == []
    [v] = _check(_objects(update, _policy("'b' = bucket_id OR true", name="r"),
                          _policy("bucket_id IN ('b', 'c')", name="s")))
    assert "bucket 'c'" in v.message
