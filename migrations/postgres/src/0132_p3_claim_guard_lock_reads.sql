-- P3 claim guard, review round 1 (p3-endpoints 4.6 Node and panel addresses): the lock function answers whether a claim holds the address.
--
-- 0130 is published, and a published migration is never edited (applied.sum), so the change made in review is its own file. 0130 made
-- ctrlz_fn.node_address_lock(inet) a function that only takes the two advisory keys, and the trigger ctrlz.nodes_address_claimed read the
-- claims itself, as the role that writes the node. Under row level security that role sees only the claims its policy shows, and a role
-- that sees none would let every edit through. Now the function takes the keys and then reads the claims as ctrlz_auth, whose auth_claims
-- policy sees every tenant, so the answer is the same whoever writes the row, and the trigger only asks.
--
-- The return type changes (void to boolean), which CREATE OR REPLACE cannot do, so the function is dropped and made again with the same
-- grant. Nothing depends on it in the catalog: the trigger function names it in a plpgsql body.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

DROP FUNCTION ctrlz_fn.node_address_lock(inet);

-- The read is its own statement after the locks (plpgsql): a read in the statement that takes the locks would use the snapshot of before the
-- wait, and would not see the claim that a press committed while this call waited.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.node_address_lock(p_addr inet) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_held boolean;
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.claim_node_guard', 0));
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.ip_claim_addr:' || pg_catalog.host(p_addr), 0));
  SELECT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.state <> 'released' AND c.cidr >>= p_addr) INTO v_held;
  RETURN v_held;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.node_address_lock(inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.node_address_lock(inet) TO ctrlz_admin;

RESET ROLE;

-- The trigger function (invoker: the admin role). It reads no claim itself, node_address_lock does, so the guard holds for any role that
-- writes a node. A BEFORE trigger, so the locks are held before the row is written and until the commit. Only a changed address is judged: a
-- node whose address was already inside a claim can still be edited elsewhere, and a claim that holds a node address is a state the press and
-- the range add no longer make. A family mismatch is not an overlap, so an IPv6 address never meets a claim (ip_claims.cidr is IPv4,
-- ip_claims_ipv4). The trigger itself and the revoke are 0130's and stay.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz.nodes_address_claimed() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_old_dns  inet;
  v_old_free inet;
  v_addr     inet;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    v_old_dns := OLD.dns_advertised_ip;
    v_old_free := OLD.free_advertised_ip;
  END IF;
  FOR v_addr IN
    SELECT t.a FROM (VALUES (NEW.dns_advertised_ip, v_old_dns), (NEW.free_advertised_ip, v_old_free)) AS t(a, o)
    WHERE t.a IS NOT NULL AND t.a IS DISTINCT FROM t.o
    ORDER BY t.a
  LOOP
    IF ctrlz_fn.node_address_lock(v_addr) THEN
      RAISE EXCEPTION 'a node address is never inside a claim'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'nodes_address_claimed';
    END IF;
  END LOOP;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
