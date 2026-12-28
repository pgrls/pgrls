"""SEC051 — Realtime-published table with RLS disabled (unfiltered broadcast).

In Supabase Realtime, a table added to the ``supabase_realtime`` publication has
its row changes streamed to subscribed clients over the Realtime websocket.
Realtime's "Postgres Changes" feature checks each ``INSERT`` and ``UPDATE``
against the table's RLS policies, evaluated as the *subscribed* role, but only
when RLS is **enabled**. On a published table with RLS **off** it checks no row:
every subscriber whose role may ``SELECT`` the table receives the changes of
every tenant's rows.

```sql
CREATE TABLE public.messages (id bigint PRIMARY KEY, room_id uuid, body text);
GRANT SELECT ON public.messages TO authenticated;
ALTER PUBLICATION supabase_realtime ADD TABLE public.messages;  -- RLS off
-- Any signed-in client that subscribes now receives every room's messages.
```

Grants still apply. A subscriber receives only the columns its role may
``SELECT``, and an ``INSERT`` or ``UPDATE`` arrives as ``Error 401:
Unauthorized``, without the row, when the role may not read the primary key. On a
table that has no primary key they arrive as ``Error 400``. (Measured by running
``realtime.apply_rls``, the function that decides this, from
https://github.com/supabase/walrus.)

SEC051 fires (warning) on a table that is a member of a Realtime publication
(default ``supabase_realtime``) and has ``ROW LEVEL SECURITY`` disabled.
Membership is resolved via ``pg_publication_tables`` at introspection time, so a
``FOR ALL TABLES`` or (PG15+) ``FOR TABLES IN SCHEMA`` publication is expanded,
not just explicit ``ADD TABLE`` members. It does not look at grants, so it also
fires on a table that no subscriber may read yet.

It is the Realtime-channel analog of [SEC001](#rule-sec001) (RLS disabled),
sharpened to name the broadcast consequence — much as [SEC049](#rule-sec049)
sharpens the PostgREST-read case. It deliberately co-fires with the rule that
reports the bare RLS-off precondition — SEC001 for a policy-free table, or
SEC032 when the table has dormant policies (SEC001 cedes those).

Severity: warning. Scope / design (deliberately narrow, low-FP):

* **RLS-enabled tables are not flagged.** With RLS on, Realtime sends an
  ``INSERT`` or ``UPDATE`` only to a subscriber whose policies admit the row
  (whether or not ``FORCE`` is set, unless the subscribed role owns the table). A
  ``DELETE`` is never checked: it reaches every subscriber of the table, with
  at most the primary key of the old row. A permissive ``USING (true)`` policy that defeats that
  filtering is [SEC008](#rule-sec008)'s domain, not duplicated here.
* **Gated to Realtime publications.** Only the ``publications`` set (default
  ``["supabase_realtime"]``) is treated as broadcasting; a table in some other,
  non-Realtime logical-replication publication is not flagged. A database with
  no Realtime publication (the non-Supabase case) therefore produces no
  findings.
* Needs publication introspection (``pg_publication_tables``, snapshot v22+). On
  an offline ``--sql-file`` source — which cannot model ``CREATE PUBLICATION`` —
  the rule is reported as skipped rather than silently passing.

Configurable via ``[lint.rules.SEC051]``:

* ``publications`` — the publication names treated as Realtime broadcast
  channels (default ``["supabase_realtime"]``).
* ``allowlist`` — table ids (``schema.table``) deliberately broadcast without
  RLS (e.g. a public presence / heartbeat table), exempted from the rule.
"""
from __future__ import annotations

from typing import Any

from pgrls.model import Schema, Table
from pgrls.rules._allowlist import (
    _list_of_strings,
    parse_table_ref_allowlist,
    table_in_allowlist,
)
from pgrls.violations import Severity, Violation

# Supabase's Realtime publication — the channel whose member tables stream row
# changes to subscribed clients.
_DEFAULT_PUBLICATIONS = ("supabase_realtime",)


def _parse_publications(options: dict[str, Any]) -> set[str]:
    raw = options.get("publications")
    if raw is None:
        return set(_DEFAULT_PUBLICATIONS)
    return set(
        _list_of_strings(
            "SEC051", raw, "publication names", option="publications"
        )
    )


class SEC051:
    id: str = "SEC051"
    severity: Severity = "warning"
    title: str = "Realtime-published table has RLS disabled (unfiltered broadcast)"

    def check(self, schema: Schema, options: dict[str, Any]) -> list[Violation]:
        publications = _parse_publications(options)
        allowlist = parse_table_ref_allowlist("SEC051", options)
        out: list[Violation] = []
        for table in schema.tables:
            if table.rls_enabled:
                continue  # RLS on → Realtime checks inserts and updates
            member_of = sorted(set(table.in_publications) & publications)
            if not member_of:
                continue  # not a member of any Realtime publication
            if table_in_allowlist(table, allowlist):
                continue
            out.append(self._violation(table, member_of))
        return out

    def _violation(self, table: Table, publications: list[str]) -> Violation:
        pub_list = ", ".join(publications)
        return Violation(
            rule_id=self.id,
            severity=self.severity,
            title=self.title,
            message=(
                f"Table {table.qualified_name} is a member of the Realtime "
                f"publication {pub_list} but has row level security disabled, "
                "so Realtime does not check which rows a subscriber may see: "
                "one tenant's row changes reach every subscriber whose role "
                "has SELECT on the table. Enable RLS with a row-scoping "
                "policy (Realtime then checks each INSERT and UPDATE; a "
                "DELETE still sends the primary key to every such "
                "subscriber), remove the table from the publication, or allowlist "
                f"{table.qualified_name!r} in [lint.rules.SEC051] if the "
                "broadcast is intentional."
            ),
            location=table.qualified_name,
        )
