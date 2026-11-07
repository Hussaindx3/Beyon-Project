-- The audit chain's anchor store on the free cloud host (backend/app/anchor_store.py, HOSTING_OPTIONS.md section 4).
-- Run ONCE by the owner of the SECOND database (Supabase: SQL Editor), never on the main database (Neon).
-- It creates an insert-only table and the "ran_anchor" account, which may only add and read anchors.
-- The account's password is set by hand afterwards, in the same editor, and never saved in a file:
--     ALTER ROLE ran_anchor PASSWORD '<a new strong password, typed or pasted here only>';

CREATE SCHEMA IF NOT EXISTS ran_anchor;
REVOKE ALL ON SCHEMA ran_anchor FROM PUBLIC;

CREATE TABLE IF NOT EXISTS ran_anchor.chain_anchor (
    id        bigserial PRIMARY KEY,
    line      text NOT NULL CHECK (length(line) BETWEEN 2 AND 2000),
    stored_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON ran_anchor.chain_anchor FROM PUBLIC;

-- Append-only: no change and no deletion, whoever asks (a superuser must first disable the trigger, which shows)
CREATE OR REPLACE FUNCTION ran_anchor.refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit chain anchors are append-only';
END
$$;
DROP TRIGGER IF EXISTS chain_anchor_no_change ON ran_anchor.chain_anchor;
CREATE TRIGGER chain_anchor_no_change BEFORE UPDATE OR DELETE ON ran_anchor.chain_anchor
    FOR EACH ROW EXECUTE FUNCTION ran_anchor.refuse_change();
DROP TRIGGER IF EXISTS chain_anchor_no_truncate ON ran_anchor.chain_anchor;
CREATE TRIGGER chain_anchor_no_truncate BEFORE TRUNCATE ON ran_anchor.chain_anchor
    FOR EACH STATEMENT EXECUTE FUNCTION ran_anchor.refuse_change();

-- The API's account: log in, add and read anchors, nothing else
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ran_anchor') THEN
        CREATE ROLE ran_anchor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;
ALTER ROLE ran_anchor SET statement_timeout = '30s';
GRANT USAGE ON SCHEMA ran_anchor TO ran_anchor;
GRANT SELECT, INSERT ON ran_anchor.chain_anchor TO ran_anchor;
GRANT USAGE ON SEQUENCE ran_anchor.chain_anchor_id_seq TO ran_anchor;
