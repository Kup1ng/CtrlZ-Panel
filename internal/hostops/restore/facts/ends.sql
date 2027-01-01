-- What a restore ends whether or not it has facts (9.7). Both runs begin with this text: the replay (replay.sql, sections 4 and 14) and the
-- small transaction of a restore that has no facts (ends.go), so the two cannot drift. Nothing here is built from data: the caller makes the
-- temporary tables `facts` (empty without facts), `p` and `rep` first.

CREATE FUNCTION pg_temp.flag(k text) RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT coalesce((SELECT v = '1' FROM pg_temp.p WHERE k = $1), false) $$;
CREATE FUNCTION pg_temp.note(rule text, n bigint, why text DEFAULT '') RETURNS void LANGUAGE sql AS $$ INSERT INTO pg_temp.rep VALUES ($1, $2, $3) $$;

-- With --stale-facts or --closing-only every active claim is released: the address may be another network's now, and its new holder would be
-- answered by, and logged to, the old tenant. One that the facts hold as suspended is left for the replay to suspend: a released claim is
-- proven again by its holder, which would end the suspension. A claim that is already suspended is not active and stays so.
CREATE FUNCTION pg_temp.release_stale_claims() RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE n bigint := 0;
BEGIN
  IF pg_temp.flag('stale') OR pg_temp.flag('closing_only') THEN
    UPDATE ctrlz.ip_claims c SET state = 'released'
     WHERE c.state = 'active'
       AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'ip_claims' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.id AND x.r->>'state' = 'suspended');
    GET DIAGNOSTICS n = ROW_COUNT;
  END IF;
  RETURN n;
END $$;

-- Every session, refresh token, one-time code and ticket of users and admins ends. A revocation stays (trigger revocation_stays), so a
-- session that was revoked after the point is not brought back by this either.
CREATE FUNCTION pg_temp.end_sessions() RETURNS void LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
  UPDATE ctrlz.sessions SET revoked_at = now() WHERE revoked_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM pg_temp.note('sessions_ended', n);
  UPDATE ctrlz.refresh_tokens SET revoked_at = now() WHERE revoked_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM pg_temp.note('refresh_tokens_ended', n);
  UPDATE ctrlz.admin_sessions SET revoked_at = now() WHERE revoked_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM pg_temp.note('admin_sessions_ended', n);
  UPDATE ctrlz.otp_challenges SET consumed_at = now() WHERE consumed_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM pg_temp.note('one_time_codes_ended', n);
  DELETE FROM ctrlz.auth_tickets;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM pg_temp.note('tickets_deleted', n);
END $$;
