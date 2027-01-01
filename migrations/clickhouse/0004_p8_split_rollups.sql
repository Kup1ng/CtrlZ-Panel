-- +goose NO TRANSACTION
-- ctrlz:expand
-- P5 5.6 (owner decision 4 of D167): a plan's log ceiling is far above the one the rollups were sized for, and their keys hold values one
-- account makes up freely (the hash of any client label, the address its own authoritative server answers with, a rule of its own). The
-- hub marks a row past its split budget with in_domains = 2, and the four views then write it with the zero client, no network and no
-- rule reference: it adds to the totals and not to the keys. dns_raw keeps the query as it was. 0 and 1 mean what they meant, so the rows
-- of an older hub are written as before. Every column of the raw table is named through its alias r: a result column has the name of the
-- column it is made from.
--
-- Each view is dropped and made again under its name, never altered. On the pinned server (26.8) the dedup id of a block that a view writes
-- holds the view's id: its name after a CREATE or a server start, its UUID after an ALTER and until the next start. A block stored after an
-- ALTER and sent again after a restart was new to the rollup and counted twice (ClickHouse PR 139503 fixes it, from 26.12). A DROP of a
-- view leaves its target table, with the rows and the dedup log.
--
-- Between a DROP and its CREATE there is no view, and a row inserted then is missing from that rollup for good. So the two stand together,
-- and no hub may insert while this runs: an upgrade stops the old hub first (host-upgrade.sh stop-apps) and the new one waits until this
-- migration is recorded (SchemaVersionNeeded). A run by hand stops the hub first. A run that stopped half way is run again, from the top;
-- until it has ended a view can be missing. A rollback over such a run runs it once more (migrations/clickhouse/README.md).

-- +goose Up
DROP VIEW IF EXISTS ctrlz.mv_reason;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_reason TO ctrlz.agg_reason
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  r.tenant_id AS tenant_id, r.ref_kind AS ref_kind,
  toStartOfInterval(r.ts, toIntervalMinute(30)) AS bucket,
  r.endpoint_id AS endpoint_id,
  if(r.in_domains = 2, toUUID('00000000-0000-0000-0000-000000000000'), r.client_id) AS client_id,
  r.profile_id AS profile_id, r.profile2_id AS profile2_id, r.protocol AS protocol, r.action AS action,
  r.decision_stage AS decision_stage,
  if(r.in_domains = 2 AND r.ref_kind = 'rule', '', r.decision_ref) AS decision_ref,
  toUInt8(least(90, 30 * r.ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw AS r
GROUP BY ALL;

DROP VIEW IF EXISTS ctrlz.mv_geo_src;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_geo_src TO ctrlz.agg_geo
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  r.tenant_id AS tenant_id, 'src' AS dir,
  toStartOfInterval(r.ts, toIntervalMinute(30)) AS bucket,
  r.endpoint_id AS endpoint_id,
  if(r.in_domains = 2, toUUID('00000000-0000-0000-0000-000000000000'), r.client_id) AS client_id,
  r.profile_id AS profile_id, r.profile2_id AS profile2_id, r.protocol AS protocol, r.action AS action,
  if(r.in_domains = 2, '', r.source_country) AS country,
  if(r.in_domains = 2, 0, r.source_asn) AS asn,
  toUInt8(least(90, 30 * r.ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw AS r
GROUP BY ALL;

-- A row with no network has no destination, so past the budget there is no row here at all.
DROP VIEW IF EXISTS ctrlz.mv_geo_dst;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_geo_dst TO ctrlz.agg_geo
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  r.tenant_id AS tenant_id, 'dst' AS dir,
  toStartOfInterval(r.ts, toIntervalMinute(30)) AS bucket,
  r.endpoint_id AS endpoint_id, r.client_id AS client_id,
  r.profile_id AS profile_id, r.profile2_id AS profile2_id, r.protocol AS protocol, r.action AS action,
  r.answer_country AS country, r.asn AS asn,
  toUInt8(least(90, 30 * r.ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw AS r
WHERE r.in_domains != 2 AND (r.answer_country != '' OR r.asn != 0)
GROUP BY ALL;

DROP VIEW IF EXISTS ctrlz.mv_domain;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_domain TO ctrlz.agg_domain
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  r.tenant_id AS tenant_id,
  toDate(r.ts, 'Asia/Tehran') AS bucket,
  r.endpoint_id AS endpoint_id,
  if(r.in_domains = 2, toUUID('00000000-0000-0000-0000-000000000000'), r.client_id) AS client_id,
  r.profile_id AS profile_id, r.profile2_id AS profile2_id, r.action AS action,
  if(r.in_domains = 1, r.qname_norm, '') AS name,
  toUInt8(least(90, 30 * r.ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw AS r
GROUP BY ALL;

-- +goose Down
DROP VIEW IF EXISTS ctrlz.mv_domain;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_domain TO ctrlz.agg_domain
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  tenant_id,
  toDate(ts, 'Asia/Tehran') AS bucket,
  endpoint_id, client_id, profile_id, profile2_id, action,
  if(in_domains = 1, qname_norm, '') AS name,
  toUInt8(least(90, 30 * ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw
GROUP BY ALL;

DROP VIEW IF EXISTS ctrlz.mv_geo_dst;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_geo_dst TO ctrlz.agg_geo
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  tenant_id, 'dst' AS dir,
  toStartOfInterval(ts, toIntervalMinute(30)) AS bucket,
  endpoint_id, client_id, profile_id, profile2_id, protocol, action,
  answer_country AS country, asn,
  toUInt8(least(90, 30 * ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw
WHERE answer_country != '' OR asn != 0
GROUP BY ALL;

DROP VIEW IF EXISTS ctrlz.mv_geo_src;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_geo_src TO ctrlz.agg_geo
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  tenant_id, 'src' AS dir,
  toStartOfInterval(ts, toIntervalMinute(30)) AS bucket,
  endpoint_id, client_id, profile_id, profile2_id, protocol, action,
  source_country AS country, source_asn AS asn,
  toUInt8(least(90, 30 * ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw
GROUP BY ALL;

DROP VIEW IF EXISTS ctrlz.mv_reason;
CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_reason TO ctrlz.agg_reason
DEFINER = ctrlz_migrator SQL SECURITY DEFINER
AS SELECT
  tenant_id, ref_kind,
  toStartOfInterval(ts, toIntervalMinute(30)) AS bucket,
  endpoint_id, client_id, profile_id, profile2_id, protocol, action, decision_stage, decision_ref,
  toUInt8(least(90, 30 * ttl_months)) AS ttl_full_days,
  count() AS queries
FROM ctrlz.dns_raw
GROUP BY ALL;
