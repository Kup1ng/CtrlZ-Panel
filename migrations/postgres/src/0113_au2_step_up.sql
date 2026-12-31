-- AU2 (docs/specs/p1-auth.md 3.5a, owner decision D88): the single-use step-up token of a session.
--
-- The operations the owner listed ask for a proof made for the request, every time, whatever the 2 hour window says. The proof is a
-- token the client gets from a reauth call that names the request (`for`), and the pipeline spends it in one UPDATE of the caller's own
-- session row. The slot is three columns on the row, all set or all NULL:
--
--  * step_up_hash: the sha256 of the token. The token is shown once in the 201 body and nowhere else, so a read of the table gives
--    nothing to replay; guarded.yaml still keeps the column with the writer of token_hash, as a credential.
--  * step_up_target: the method and the path of the one request the token is for ("DELETE /account/passkeys/<id>").
--  * step_up_until: the end of the five minutes the token lives, on the application clock (clocks.yaml): Go stamps it and Go compares it.
--
-- One slot and not a table: a new token replaces an unspent one, a rotation, a refresh and the end of the session clear it (the same
-- statements that move token_hash), and no sweep is needed. No grant changes: ctrlz_tenant has S I U D on sessions and ctrlz_admin the
-- same on admin_sessions, and every other role names its columns, so none of them reads or writes the new ones.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.sessions
    ADD COLUMN step_up_hash   bytea       CHECK (octet_length(step_up_hash) = 32),
    ADD COLUMN step_up_target text        CHECK (char_length(step_up_target) BETWEEN 1 AND 520),
    ADD COLUMN step_up_until  timestamptz,
    ADD CONSTRAINT sessions_step_up_whole CHECK (num_nulls(step_up_hash, step_up_target, step_up_until) IN (0, 3));

ALTER TABLE ctrlz.admin_sessions
    ADD COLUMN step_up_hash   bytea       CHECK (octet_length(step_up_hash) = 32),
    ADD COLUMN step_up_target text        CHECK (char_length(step_up_target) BETWEEN 1 AND 520),
    ADD COLUMN step_up_until  timestamptz,
    ADD CONSTRAINT admin_sessions_step_up_whole CHECK (num_nulls(step_up_hash, step_up_target, step_up_until) IN (0, 3));
