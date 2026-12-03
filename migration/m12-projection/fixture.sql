BEGIN;
-- Disposable PostgreSQL performance fixture. Keep application migrations separate.
DO $fixture$ BEGIN
    IF current_database() !~ '^chezhi_server_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'M12 projection requires a disposable benchmark database';
    END IF;
    IF NOT pg_try_advisory_xact_lock(39184272003) THEN
        RAISE EXCEPTION 'M12 projection maintenance requires an offline deployment';
    END IF;
END $fixture$;
\ir schema.sql
COMMIT;
