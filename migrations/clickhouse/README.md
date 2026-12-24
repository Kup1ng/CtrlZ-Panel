# ClickHouse migrations

ClickHouse holds analytics only: `dns_raw`, the two tables the hub writes from counters and the five rollups
(P5 3.5). Migrations are goose files `NNNN_name.sql`, each `-- +goose NO TRANSACTION` because ClickHouse has none,
and are run by the Compose one-shot `migrate-analytics` (`ctrlz migrate-analytics`) as `ctrlz_migrator`.
goose's version table is `ctrlz_meta.schema_migrations`, so the database `ctrlz` holds data tables and views only
and every one of its tables has `tenant_id` first in its sorting key.

- 0001 and 0002: the raw table, the counter tables and the rollups.
- 0003: the materialized views, `SQL SECURITY DEFINER` with definer `ctrlz_migrator`.
- 0004: the four views of the raw log leave the client, the networks and the rule out of a row past its account's split budget
  (P5 5.6). Each is dropped and made again under its name.
- `access.sql`, which is not a migration: the row policies `tenant_only` and `maintenance` and the quota `reader`.
  The runner applies it before 0001 and again on every run, with OR REPLACE. A table with no policy at all is
  read without a filter, so the policies must exist before the first table, and they live in the server's access
  directory, which a restore of the data alone does not bring back.

The five users and their grants, profiles and constraints are `deploy/compose/clickhouse/users.xml`; the
passwords are written by the start wrapper of the `clickhouse` service from five Docker secrets.

Rules:

- Every statement is idempotent (`CREATE ... IF NOT EXISTS`, `DROP ... IF EXISTS`), because a run that stopped half way is run again.
- A view is never altered while the pinned server is older than 26.12. It is changed by `DROP VIEW IF EXISTS` and
  `CREATE MATERIALIZED VIEW IF NOT EXISTS` under the same name, with the same `TO` table, definer and
  `SQL SECURITY DEFINER`, and `Down` writes the earlier statement back word for word. Why: the dedup id of a block that
  a view writes holds the view's id, which on 26.8 is its name after a `CREATE` or a server start and its UUID after
  any `ALTER` until the next start. A block stored after an `ALTER` and sent again after a restart is then counted
  twice in the rollup (ClickHouse PR 139503, in 26.12). A lint refuses the `ALTER`, a `CREATE` over a view that is
  still there (the server does nothing and says nothing), and a statement between a `DROP` and its `CREATE`.
- A change of a view leaves a moment without it, and a row inserted then is missing from its rollup for good. So
  each `DROP` stands next to its `CREATE`, and nothing may insert while the migration runs. `ctrlz upgrade` stops the
  hub before it migrates, and the new hub waits for the migration (`SchemaVersionNeeded`, raised in the same change).
  A run by hand, `docker compose up` of a new release included, stops the hub first (`docker compose stop hub`).
  A run that stopped half way is run again until it ends. The older release does not know how to make a dropped view
  again, so a rollback over a migrate that did not end runs `migrate-analytics` of the newer release once more before
  the older apps start. That is best effort: if it says that statistics views may be missing, or a run was made by
  hand, finish the run before the hub of either release inserts. `SHOW TABLES FROM ctrlz LIKE 'mv%'` lists the five
  views; a missing one is made again by running `migrate-analytics` of the newer release to its end.
- A new table is added to the grants of `users.xml` in the same change (a lint compares the two), and its sorting
  key starts with `tenant_id`.
- Every query goes through one Go package that takes the tenant from the context (R6); the row policy is defence
  in depth, not the boundary.
- Expand-only in a release, contract one release later (R47). Sharding by `cityHash64(tenant_id)` arrives with
  stage C of the growth path (R37, R39).
