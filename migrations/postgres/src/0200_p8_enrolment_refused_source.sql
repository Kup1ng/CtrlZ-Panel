-- ctrlz:expand
-- Lane ENROLLIP (owner decision 9; docs/specs/p4-nodes.md 4.2a): an enrolment is bound to the one address the admin wrote,
-- and 9443 of the panel opens for that address alone. A wrong guess has to be correctable and, where the hub can see it, shown.
--
--  * refused_from and refused_at are the last source address the hub refused while it held this enrolment's own token, and
--    when. Only the token's holder can write them, one address for each enrolment, so a stranger fills nothing. A host the
--    firewall drops never gets this far.
--  * The admin gains UPDATE (bound_ip): POST /node-enrollments/{id}:source changes the address of an issued enrolment, and the
--    token and its expiry stay. The route holds it to an issued row; the freeze trigger of 0107 is unchanged, and it lets
--    these three columns change because none of them is part of the record `Enroll` writes.
--  * bound_ip stays nullable. A row issued before this release without one opens nothing and enrols nobody (the release's hub
--    requires a match), and a constraint would refuse the update by which the worker expires it.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.node_enrollments ADD COLUMN refused_from inet;
ALTER TABLE ctrlz.node_enrollments ADD COLUMN refused_at timestamptz;

-- A CHECK on the new columns alone: the previous release never writes them, and two NULLs pass.
-- ctrlz:compatible ctrlz.node_enrollments
ALTER TABLE ctrlz.node_enrollments ADD CONSTRAINT node_enrollments_refused_pair CHECK ((refused_from IS NULL) = (refused_at IS NULL));

GRANT UPDATE (refused_from, refused_at) ON ctrlz.node_enrollments TO ctrlz_hub;
GRANT UPDATE (bound_ip) ON ctrlz.node_enrollments TO ctrlz_admin;
