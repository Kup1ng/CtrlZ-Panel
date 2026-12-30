-- ctrlz:expand
-- P7, package B2F (docs/specs/p7-admin-ops.md 5.6 and 5.10, P7B2-r1-4 and r1-8): POST /users with a plan is one transaction.
--
-- Until now the route made the account on the default plan in the global transaction and then set the plan in a second WithTenant
-- transaction. A failure between the two left an account on the wrong plan with its 201 never sent, and the one-time password, which
-- is shown once and nowhere else, was lost with it. admin_create_user takes the plan itself, so the tenant row is made on that plan,
-- and the route writes its audit row (user.create with the plan) in the same transaction.
--
--  1. admin_create_user gains p_plan_id (NULL: the default plan, as before) and a third result column, plan_id, the plan the account
--     was put on, so the audit row names the default plan too.
--
-- An empty result still means "nothing was made". It now has two causes, a taken phone and a plan that is not there (or was deleted
-- between the route's read and the insert: the foreign key says so, and the subtransaction undoes the tenant row). The route tells them
-- apart by asking whether the plan exists, in the same transaction.
--
-- A function cannot change its result row in place, so the old three-argument function is dropped and the new one made. No release is in
-- use before the migration of item 14 of the spec (schema_compat, package C3, which is numbered after every file of this wave), so no
-- older code is left that calls the old signature; 0140 did the same for tenant_plan. The new parameter has a default, so the callers
-- that pass three arguments (the ctrlz-admin bootstrap path and the tests of the function) still work and read the first two columns.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

DROP FUNCTION ctrlz_fn.admin_create_user(text, text, text);

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_create_user(p_phone text, p_password_hash text, p_locale text, p_plan_id uuid DEFAULT NULL)
RETURNS TABLE (tenant_id uuid, user_id uuid, plan_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid;
  v_plan   uuid;
  v_user   uuid;
BEGIN
  IF p_phone IS NULL OR p_phone !~ '^\+[1-9][0-9]{7,14}$'
     OR p_password_hash IS NULL OR p_password_hash = ''
     OR COALESCE(p_locale, 'fa') NOT IN ('fa', 'en') THEN
    RETURN;
  END IF;

  IF p_plan_id IS NULL THEN
    SELECT p.id INTO v_plan FROM ctrlz.plans p WHERE p.is_default;
  ELSE
    SELECT p.id INTO v_plan FROM ctrlz.plans p WHERE p.id = p_plan_id;
    IF v_plan IS NULL THEN
      RETURN;
    END IF;
  END IF;

  BEGIN
    INSERT INTO ctrlz.tenants (id, plan_id) VALUES (pg_catalog.uuidv7(), v_plan) RETURNING ctrlz.tenants.id INTO v_tenant;
    INSERT INTO ctrlz.users (tenant_id, phone_e164, password_hash, locale, must_reset, password_expires_at)
    VALUES (v_tenant, p_phone, p_password_hash, COALESCE(p_locale, 'fa'), true, pg_catalog.now() + interval '72 hours')
    RETURNING ctrlz.users.id INTO v_user;
    INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES (v_tenant);
  EXCEPTION WHEN unique_violation OR foreign_key_violation THEN
    -- A taken phone, or a plan that a delete took between the read above and the insert. The subtransaction undoes the tenant row.
    RETURN;
  END;

  RETURN QUERY SELECT v_tenant, v_user, v_plan;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_create_user(text, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_create_user(text, text, text, uuid) TO ctrlz_admin;

RESET ROLE;
