# Growth path

Ctrl Z starts as Compose on one server and is meant to grow in three stages without a rewrite of the schema or the roles.
This file says, for each stage, what moves, which settings move it, and what the schema already gives. It also says what
is proven by a test (T-378, `internal/store/growth` and `internal/lint/clickhouse_sortingkey_test.go`) and what is not.
A test in `internal/store/growth` reads this file: a setting named below that no longer exists, or a stage that loses one
of its three parts, fails the build.

| Stage | Layout | Why the schema allows it |
|---|---|---|
| 1 | Compose on one server, profile `mini`, `small` or `standard` | the present state |
| 2 | Postgres and ClickHouse on a server of their own, a streaming replica for Postgres | `api` and `admin` keep no state of their own, and each role has its own login and password |
| 3 | sharded analytics and more than one `hub` | `tenant_id` leads the sorting key of every ClickHouse table, and nodes read one log by `seq` and are bound to no instance of the hub |

A tenant table's primary key leads with `tenant_id` in every stage, so a later split or partition by tenant needs no
change of keys either.

## Stage 1: Compose on one server

**What it is.** `deploy/compose/docker-compose.yml`: `caddy`, `api`, `admin`, `worker`, `hub`, `postgres`, `clickhouse`,
two Valkey servers (one for `api`, one for `admin`), the two web containers and the one-shots. The profile
(`deploy/compose/profiles/mini.env`, `small.env` or `standard.env`, chosen from the memory of the server by `ctrlz install` or `scripts/select-profile.sh`) sets the memory of each
container, the Postgres tuning and the connection numbers.

**What moves.** Nothing. This is the starting point and what every other stage is measured from.

**Settings.** `CTRLZ_PROFILE`, and the per-role connection numbers of the profile: `CTRLZ_PG_CONN_TENANT`,
`CTRLZ_PG_CONN_HUB`, `CTRLZ_PG_CONN_WORKER`, `CTRLZ_PG_CONN_ADMIN`, applied once by the bootstrap
(`migrations/postgres/bootstrap/15-role-bounds.sql`), and the pool sizes of the services (`CTRLZ_API_DB_MAX_CONNS` and
the like). Postgres and ClickHouse are reached by name over the `backend` network, which has no route out, with
`CTRLZ_DB_SSLMODE` at `disable`.

**What the schema gives.** Every tenant table has `tenant_id` first in its primary key, forced row-level security and
the `tenant_isolation` policy. Every ClickHouse table has `tenant_id` first in its sorting key. One login per service
role, none of them able to bypass row-level security.

## Stage 2: Postgres and ClickHouse on another server, with a replica

**What moves.** `postgres` and `clickhouse` leave the Compose host. Postgres gets a streaming replica. The services stay
where they are and are given the new addresses.

- `api` and `admin` hold no state that has to follow them: sessions and tokens are rows in Postgres, and the limiter
  counts are in Valkey. Two exceptions to know about: the places of the analytics admission point (P5 6.2) are counted
  in process memory, so with a second `api` the count is per process; and Valkey stays with the host that runs the two
  zones (it is not part of this stage).
- `worker`: its jobs take a lease of their own (`ctrlz.leases`), so a second worker does not run a job twice. The
  filter preview queue is one worker wide for the whole install (`internal/worker/batchjobs`), which a second worker
  does not widen.
- Writers and everything that takes a lock stay on the **primary**: `migrate`, the compiler (one writer of `config_log`
  under `ctrlz_fn.config_log_lock()`, an advisory lock), the leases, River, the hub. Advisory locks and `FOR UPDATE` do
  not exist on a standby.
- The replica is a standby for failover, backups and read-only reports. **No service routes a read to it today**: each
  role has one database address. What is proven is that a tenant reading the replica sees only its own rows (below),
  so a later read-only route does not weaken the boundary. A read routed there must tolerate replication lag.
- **Two tables do not exist on the replica.** `domain_tests` and `filter_preview_results` are `UNLOGGED` on purpose (a
  domain a person tests must reach no write-ahead log and no replica, migration 0108), and a standby cannot read an
  unlogged table. A future read-only route must keep domain tests and the filter preview on the primary.

**Settings.**

- Postgres address and mode: `CTRLZ_DB_HOST`, `CTRLZ_DB_PORT`, `CTRLZ_DB_NAME` and `CTRLZ_DB_SSLMODE`, set to
  `verify-full` for a database on another host. The authority that signed the server's certificate is named by
  `PGSSLROOTCERT` (the environment variable of libpq, which pgx reads; the store puts nothing about it in the DSN).
  `verify-full` checks the chain and that the host in `CTRLZ_DB_HOST` is a name or address the certificate carries. The
  password of each role stays in its secret file (`CTRLZ_DB_PASSWORD_FILE`).
- The server side: `ssl = on` with its certificate and key (the key must be owned by the server user and not readable by
  others), `hostssl` rules in `pg_hba.conf` in place of the `samenet` and fixed-address rules of
  `deploy/compose/postgres/pg_hba.conf`, whose addresses are those of the Compose `backend` network, and a `hostssl
  replication` rule for the replica's login. The migrator, key tool and domain-apply logins are let in from one address
  each today; in stage 2 that address is the one their host gets.
- The replica: a login with the REPLICATION attribute (none of the service roles has it), `pg_basebackup -R` over TLS,
  `hot_standby = on`, and `max_connections` **at least that of the primary** (a standby refuses to start below it).
- Connection numbers add up per instance. A second `api` doubles `CTRLZ_API_DB_MAX_CONNS` against the role's limit
  `CTRLZ_PG_CONN_TENANT`, and a second `hub` adds 16 connections of `ctrlz_hub` (the sum of its ten pools,
  `internal/hub/pools.go`; `CTRLZ_DB_MAX_CONNS` of the hub must equal that sum) against `CTRLZ_PG_CONN_HUB`. Raise the
  role limits and `PG_MAX_CONNECTIONS` together.
- ClickHouse: `CTRLZ_CH_ADDR` of `api`, `hub` (`ctrlz_ingest`), `worker` (`ctrlz_preview` and `ctrlz_janitor`) and of the
  one-shot `migrate-analytics`. **Not built: TLS to ClickHouse.** `analytics.ConnConfig.TLS` exists in the reader, but no
  setting fills it and the hub writer, the janitor and the migration runner have none. Until a client-side TLS setting and
  the server's `tcp_port_secure` are added, a ClickHouse on another server must be reached over a network that only the
  panel can use. A password and every tenant's queries cross that link in the clear otherwise.

**What the schema gives.** Role separation: a login per service, so the pg_hba rule and the connection limit of each role
move with the address. `ctrlz_fn` functions and policies are in the database and replicate with it. Row-level security is
in the catalog, not in the connection, so it holds on a replica as on the primary.

**Proven (T-378).** `TestStage2ReplicaOverTLSKeepsTheTenantsApart`: a primary and a replica in two containers; the
primary serves TLS and the replica takes its base backup and streams over TLS (the primary shows the standby `streaming`
with an SSL connection); the store opens both with `verify-full` and `PGSSLROOTCERT`; the two-tenant reads (each tenant sees exactly the rows the superuser finds under its own key, and the other tenant has
rows too, in every table the tenant role may read, and cannot read the others) give the same answer on the replica as on
the primary once the standby has replayed the primary's write position; the one exception is the two unlogged tables,
which the primary serves and the standby refuses to read; the replica refuses a read-write transaction; `verify-full` is refused for a
certificate of another authority and for a name the certificate does not carry.

**Not proven, not built.** deploy/compose/stage2.yml (the whole stage as a Compose file with a second network) is not
built: it needs the ClickHouse TLS above, a replication login in the bootstrap, a `br-cz-` bridge in the host firewall
table of P6 9.5, and a run on real hosts. The services' own containers are not run against the replica in the test, so
the Go test is the check of the Postgres half of stage 2 and nothing proves the ClickHouse half or the whole layout.

## Stage 3: sharded analytics and more than one hub

### Analytics

**What moves.** ClickHouse becomes several shards. A tenant's rows live on one shard, chosen by `cityHash64(tenant_id)`
(the ClickHouse README of `migrations/clickhouse` calls this stage C).

**Settings.** The tables change engine (replicated and distributed variants), which is a new migration and follows the
expand-only rule of that README: the table settings of P5 3.5 (`non_replicated_deduplication_window` and the others)
have replicated counterparts and are not carried over by name. The reader (`internal/analytics`) takes the tenant from
the context for every query, so the place where a query is sent to a shard is one package. `CTRLZ_CH_ADDR` becomes the
address of a distributed entry point or a list.

**What the schema gives.** `tenant_id` is the first element of the sorting key of all seven tables: `dns_raw`, `counts_5m`, `agg_category` and the
four rollups the materialized views fill. A query by tenant reads one range of one shard, and a shard key
on the same column co-locates a tenant's raw rows with its rollups.

**Proven (T-378).** `TestClickHouseSortingKeysStartWithTheTenant` asks a real ClickHouse, after the real migrations, for
the sorting key of every table of `ctrlz`; `TestClickHouseMigrationsShape` reads the same fact from the text of the
migrations. Neither proves a shard layout.

### More than one hub

**What moves.** A second `hub` process on the same database, and a way for nodes to reach either.

**What is the same for both hubs.** The log is in Postgres: nodes read it by `seq` (`FetchEntries` after their own
applied position, from `config_log`), so no entry belongs to an instance. Both hubs hold the same node CA, the same
`hub_tls` key (a node pins the SPKI of that key, so the pin is the same) and the same policy key (`policy_key`), so
a head signed by either verifies under the same root.

**What is per hub, and what to do about it.**

- **Who decides.** The evaluator of failover, the signing of heads and `ServerTime` run only under the lease
  `hub-decider` (renewed every 2 s, 10 s of life, `internal/hub/hubctl`). A hub that does not hold it signs no head
  (`GetHead` answers unavailable and the signer is not called) and decides nothing. A hub counts the lease as held until
  ten seconds after its last confirmed renewal, so on a cut database the old holder stops before another can take it.
  Entries themselves are served by any hub: they are the log's, and only a signed head makes a node believe them.
- **Rollout state.** The release point and the per-node cursor of a catalog rollout (`internal/hub/hubroll`) are in the
  memory of each hub. A hub that starts begins every cursor at the release point, so a node that moves to a fresh hub
  is released at once, ahead of a canary walk the first hub was running. Moving a node during a catalog rollout is not
  neutral.
- **Write-ahead log of analytics.** Each hub has its own volume (`hub_spool`, `CTRLZ_HUB_SPOOL_DIR`) with one log, one
  read position and one quota per node and stream, a `checkpoint.json` with the dedupe ring of the last 1024 batch ids
  of each node and stream, and its own `spool_key`. The batches a node left on hub A are read and written to
  ClickHouse by hub A and only by it, so hub A may not be removed before its logs are drained. A batch the node resends
  to hub B because hub A never acknowledged it is a new batch to B: the ring does not know it, and the ClickHouse
  insertion token is built from B's own stream counters, so ClickHouse does not collapse the two. Therefore a node stays
  on one hub, or the dedupe moves into the database (P5 5.3).
- **Memory only.** The latest heartbeats (`Trackers`) and the open streams are in each hub's memory.
- **Database connections.** 16 per hub (stage 2 above).
- **Addresses.** A node holds one hub address (`agent.conf`, `Hub`), taken from the install command
  of the node, which carries the host the hub names in its own `CTRLZ_HUB_HOST`. With two hubs that host must be a name
  both answer under. Two hubs behind one name need that name to reach both; nothing here balances them.

**Settings.** `CTRLZ_HUB_HOST`, `CTRLZ_HUB_LISTEN`, `CTRLZ_HUB_SPOOL_DIR`, `CTRLZ_SPOOL_KEY_FILE`,
`CTRLZ_HUB_WAL_LOGS_MAX`, `CTRLZ_HUB_WAL_COUNTERS_MAX`, `CTRLZ_DB_MAX_CONNS`.

**What the schema gives.** `config_log.seq` is one hash-chained sequence under one writer (the compiler's lease), the
`leases` table is the one place a hub-decider is named, and `nodes.applied_seq` is the node's own place in the log.

**Proven (T-378).** `TestTwoHubsShareOneDatabaseAndOnlyTheLeaseHolderSigns`: two hub processes (each with its own store,
lease, rollout state, feed and transfer service, the real ones) on one database. Only the holder of `hub-decider`
signs and the other's signer is never called; when the holder stops renewing, the other takes the lease after the
database says it ended and at no moment do both count themselves as holders; a node that read entries 1 to 3 from the
first hub reads 4, then 5 and 6 from the second, with the log's own hashes, no gap and no repeat, and gets a verifiable
head from the new holder only.

**Not proven.** The mTLS listener and the Control stream of two hubs, the node's reconnect, the analytics WAL of two hubs
and the dedupe above, and a catalog rollout across two hubs. They are a run of two `hub` services on real hosts.

## Where each statement is checked

| Statement | Check | Where it runs |
|---|---|---|
| every tenant table's primary key leads with its tenant column | `TestEveryTenantTableKeyStartsWithTheTenant` (with catalog checks 02 and 06 and their mutants) | GitHub, Postgres container |
| every ClickHouse table's sorting key starts with `tenant_id` | `TestClickHouseSortingKeysStartWithTheTenant`, `TestClickHouseMigrationsShape` | GitHub, ClickHouse container; the second needs none |
| Postgres over TLS with `verify-full`, a streaming replica, the two-tenant reads on it | `TestStage2ReplicaOverTLSKeepsTheTenantsApart` | GitHub, two Postgres containers |
| two hubs, one holder of `hub-decider`, a node moves without a missed entry | `TestTwoHubsShareOneDatabaseAndOnlyTheLeaseHolderSigns` | GitHub, Postgres container |
| this file names settings that exist | TestGrowthPathNamesRealSettings (the test that reads this file) | anywhere, with `-short`: the package's TestMain starts a Postgres container without it |
