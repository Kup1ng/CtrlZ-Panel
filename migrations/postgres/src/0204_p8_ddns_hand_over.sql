-- ctrlz:expand
-- P3 4.5 and 5 (the P3 gate, T-402): when the DDNS host that owns an authorized row moves away or is deleted and another host of the
-- Endpoint still resolves to the address, the row passes to that host instead of being deleted (internal/store/p4_periodic.go,
-- DDNSHandOver). The worker and the tenant's host delete therefore write the one column that says who owns a row, and no other: the
-- address, the Endpoint and the source stay as their insert made them.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT UPDATE (ddns_host_id) ON ctrlz.authorized_ips TO ctrlz_tenant, ctrlz_worker;
