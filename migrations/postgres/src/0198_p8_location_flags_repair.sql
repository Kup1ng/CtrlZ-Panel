-- ctrlz:expand
-- T-401-isolation-1: repair the location flags of services once, after the upgrade that judges them right.
--
-- Why. Until this release the recomputation skipped a service that was switched off, and switching it on again kept the stored flag, so a
-- row could stay flagged while its location was available (the node then acts as Bypass for it) until availability happened to change.
-- Nothing periodic looks at the flags.
--
-- What. The job that already judges every profile of every tenant (locations_changed, p4b-proxy 6.3) is queued once. It writes only the
-- rows whose flag is wrong. ctrlz upgrade stops the apps before it migrates, so the worker that takes the job is the new one. A job of
-- this kind that is already waiting or half done does the same work, since the new worker starts it from the first account, so the
-- one-active-job index may keep it and drop this one. An install that has no location yet has no row that could be wrong and queues none.

-- +goose Up

INSERT INTO ctrlz.admin_jobs (kind, params)
SELECT 'locations_changed', '{}'::jsonb WHERE EXISTS (SELECT 1 FROM ctrlz.locations)
ON CONFLICT DO NOTHING;
