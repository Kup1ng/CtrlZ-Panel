-- The rows old-layout.sh plants in the old layout, so that a later step can compare them after a conversion (p7-panel-convert 8):
-- two tenants with a user, a session, a passkey, an API token, a profile and an endpoint each, one node and one certificate.
-- Every value is made up. It runs once, as the superuser, in one transaction; psql gives the certificate as :chain.
-- The node is 'pending' and takes slot 4: an active node would be asked for a heartbeat, and slots 1 and 2 stay free for the nodes
-- that a conversion test enrols. The certificate is retired, so that nothing serves or renews it.

INSERT INTO ctrlz.tenants (id, plan_id)
  SELECT t.id, p.id FROM (VALUES ('00000000-0000-7000-8000-0000000a0001'::uuid), ('00000000-0000-7000-8000-0000000b0001'::uuid)) AS t(id),
    ctrlz.plans p WHERE p.is_default;
INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES
  ('00000000-0000-7000-8000-0000000a0001'),
  ('00000000-0000-7000-8000-0000000b0001');

INSERT INTO ctrlz.users (tenant_id, id, phone_e164, password_hash) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0002', '+989120000001', 'argon2id$adoptlab'),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0002', '+989120000002', 'argon2id$adoptlab');
INSERT INTO ctrlz.sessions (tenant_id, id, user_id, token_hash, idle_expires_at, absolute_expires_at, last_seen_at) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0003', '00000000-0000-7000-8000-0000000a0002',
   convert_to('adoptlab-session-a', 'UTF8'), now() + interval '1 hour', now() + interval '8 hours', now()),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0003', '00000000-0000-7000-8000-0000000b0002',
   convert_to('adoptlab-session-b', 'UTF8'), now() + interval '1 hour', now() + interval '8 hours', now());
INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, allowed_ips, expires_at) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0002', 'adoptlab', 'read',
   convert_to('adoptlab-token-a', 'UTF8'), 'czt_a', '{198.51.100.0/24}', now() + interval '365 days'),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0002', 'adoptlab', 'read',
   convert_to('adoptlab-token-b', 'UTF8'), 'czt_b', '{198.51.100.0/24}', now() + interval '365 days');
INSERT INTO ctrlz.webauthn_credentials (tenant_id, user_id, credential_id, public_key, rp_id) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0002', convert_to('adoptlab-passkey-a', 'UTF8'), '\x01'::bytea, 'panel.localhost'),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0002', convert_to('adoptlab-passkey-b', 'UTF8'), '\x01'::bytea, 'panel.localhost');

INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0004', 'adoptlab a'),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0004', 'adoptlab b');
INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id) VALUES
  ('00000000-0000-7000-8000-0000000a0001', '00000000-0000-7000-8000-0000000a0005', 'laptop a', 'linux',
   'aaaaaaaaaaaaaaaaaaaaaaaaa2', '00000000-0000-7000-8000-0000000a0004'),
  ('00000000-0000-7000-8000-0000000b0001', '00000000-0000-7000-8000-0000000b0005', 'laptop b', 'linux',
   'bbbbbbbbbbbbbbbbbbbbbbbbb2', '00000000-0000-7000-8000-0000000b0004');

INSERT INTO ctrlz.nodes (id, slot, name, status) VALUES ('00000000-0000-7000-8000-0000000c0001', 4, 'adoptlab-seed', 'pending');

INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source, names)
  VALUES ('panel', :'chain', now() - interval '1 day', now() + interval '90 days', 'retired', 'uploaded', '{panel.localhost}');
