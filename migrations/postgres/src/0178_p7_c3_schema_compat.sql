-- ctrlz:expand
-- Package C3 of P7 (docs/specs/p7-admin-ops.md 3 item 14, 10.5, 10.9 item 1): schema_compat, the floor of the code that may run on
-- this schema. The header informs and binds nothing: the lint reads only the files above the one that creates the table, and this is it.
--
-- One row, min_code, which starts at the number of this file: no release is in use before it (P6 1.2), so no rollback crosses it. Only a
-- contract migration raises it (internal/migratelint holds that), and nothing else writes it: the seven login roles can read it and none
-- can change it, so a service that is compromised cannot lower the floor and let an older release run on a schema it would damage.
-- Every service reads it when a connection opens (internal/store Config.CodeCheck, internal/app).
--
-- The file holds the table, its one INSERT, the grants and a comment: the lint of the creating migration refuses any other statement
-- that names the table, because it could make the stored row differ from the INSERT it read.

-- +goose Up

CREATE TABLE ctrlz.schema_compat (
  singleton boolean PRIMARY KEY DEFAULT true CONSTRAINT schema_compat_singleton CHECK (singleton),
  min_code  integer NOT NULL CONSTRAINT schema_compat_min_code_check CHECK (min_code > 0)
);

INSERT INTO ctrlz.schema_compat (singleton, min_code) VALUES (true, 178);

GRANT SELECT ON ctrlz.schema_compat TO ctrlz_tenant, ctrlz_hub, ctrlz_compiler, ctrlz_worker, ctrlz_admin, ctrlz_keytool, ctrlz_domain_apply;

COMMENT ON TABLE ctrlz.schema_compat IS 'The oldest code that can still live on this schema (P7 10.5). One row, written by contract migrations only.';
