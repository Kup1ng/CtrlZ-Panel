-- ctrlz:expand
-- p4-nodes 6.2 and 11.2 N15 (T-403-compiler-2): a profile the compiler cannot compile keeps its last good blob on the nodes, and
-- until now nobody was told which one. This table is what the profile's page reads to say that the last change has not reached the
-- nodes, and why.
--
-- It is derived data: the compiler writes it after the entry of a tenant's compile is committed, only when it changed, and a full
-- pass makes it again. A restore therefore does not carry it. The tenant reads its own rows and writes none; the compiler reads
-- and writes under the tenant it compiles.

-- +goose Up

CREATE TABLE ctrlz.profile_compile_problems (
  tenant_id  uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  profile_id uuid NOT NULL,
  -- compiler.ProfileReason, and the enum of the API's ProfileNotApplied.
  reason     text NOT NULL CONSTRAINT profile_compile_problems_reason_check
             CHECK (reason IN ('wildcard_suffix', 'rule', 'target', 'service', 'filter', 'options', 'internal')),
  -- A suffix of the tenant's own rules, for wildcard_suffix only.
  suffix     text CONSTRAINT profile_compile_problems_suffix_len CHECK (pg_catalog.char_length(suffix) BETWEEN 1 AND 253),
  since      timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, profile_id),
  FOREIGN KEY (tenant_id, profile_id) REFERENCES ctrlz.profiles (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT profile_compile_problems_suffix_kind CHECK ((reason = 'wildcard_suffix') = (suffix IS NOT NULL))
);
{{rls "ctrlz.profile_compile_problems"}}
GRANT SELECT ON ctrlz.profile_compile_problems TO ctrlz_tenant;
GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.profile_compile_problems TO ctrlz_compiler;
