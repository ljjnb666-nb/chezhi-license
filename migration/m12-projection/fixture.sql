BEGIN;
-- Disposable PostgreSQL performance fixture. Keep application migrations separate.
DO $fixture$ BEGIN
    IF current_database() !~ '^chezhi_server_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'M12 projection requires a disposable benchmark database';
    END IF;
END $fixture$;
LOCK TABLE chezhi_cards IN SHARE ROW EXCLUSIVE MODE;
CREATE SCHEMA chezhi_perf_projection;
CREATE TABLE chezhi_perf_projection.quantities(ref text PRIMARY KEY,n bigint NOT NULL);
CREATE TABLE chezhi_perf_projection.status(shard integer NOT NULL,kind integer NOT NULL,expiry numeric NOT NULL,
    n bigint NOT NULL,PRIMARY KEY(shard,kind,expiry));
INSERT INTO chezhi_perf_projection.quantities
    SELECT ref,count(*) FROM chezhi_cards GROUP BY ref;
INSERT INTO chezhi_perf_projection.status
    SELECT (get_byte(decode(md5(ref),'hex'),0) % 16), CASE WHEN revoked THEN 0 WHEN activated IS NULL THEN 1
                WHEN device='' THEN 2 ELSE 3 END,
           CASE WHEN revoked OR activated IS NULL THEN 0::numeric
                ELSE div(coalesce(expires,315537897600::numeric),3600)*3600 END,
           count(*) FROM chezhi_cards GROUP BY 1,2,3;
CREATE FUNCTION chezhi_perf_projection.maintain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE source text; negative boolean;
BEGIN
    CASE TG_OP
    WHEN 'INSERT' THEN source := 'SELECT ref,revoked,activated,expires,device,1 AS delta FROM new_rows';
    WHEN 'DELETE' THEN source := 'SELECT ref,revoked,activated,expires,device,-1 AS delta FROM old_rows';
    WHEN 'UPDATE' THEN source := 'SELECT ref,revoked,activated,expires,device,-1 AS delta FROM old_rows
        UNION ALL SELECT ref,revoked,activated,expires,device,1 AS delta FROM new_rows';
    ELSE RAISE EXCEPTION 'unsupported projection mutation';
    END CASE;
    EXECUTE 'WITH changed AS (
        INSERT INTO chezhi_perf_projection.quantities(ref,n)
        SELECT ref,sum(delta) FROM ('||source||') d GROUP BY ref HAVING sum(delta)<>0 ORDER BY ref
        ON CONFLICT(ref) DO UPDATE SET n=quantities.n+excluded.n RETURNING n
    ) SELECT coalesce(bool_or(n<0),false) FROM changed' INTO negative;
    IF negative THEN RAISE EXCEPTION 'negative projected quantity'; END IF;
    EXECUTE 'WITH facts AS (
        SELECT (get_byte(decode(md5(ref),''hex''),0) % 16) AS shard, CASE WHEN revoked THEN 0 WHEN activated IS NULL THEN 1
                    WHEN device='''' THEN 2 ELSE 3 END AS kind,
               CASE WHEN revoked OR activated IS NULL THEN 0::numeric
                    ELSE div(coalesce(expires,315537897600::numeric),3600)*3600 END AS expiry,delta
        FROM ('||source||') d
    ), changed AS (
        INSERT INTO chezhi_perf_projection.status(shard,kind,expiry,n)
        SELECT shard,kind,expiry,sum(delta) FROM facts GROUP BY shard,kind,expiry
            HAVING sum(delta)<>0 ORDER BY shard,kind,expiry
        ON CONFLICT(shard,kind,expiry) DO UPDATE SET n=status.n+excluded.n RETURNING n
    ) SELECT coalesce(bool_or(n<0),false) FROM changed' INTO negative;
    IF negative THEN RAISE EXCEPTION 'negative projected status'; END IF;
    RETURN NULL;
END; $body$;
REVOKE ALL ON FUNCTION chezhi_perf_projection.maintain() FROM PUBLIC;
CREATE TRIGGER chezhi_perf_projection_insert AFTER INSERT ON chezhi_cards
    REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT
    EXECUTE FUNCTION chezhi_perf_projection.maintain();
CREATE TRIGGER chezhi_perf_projection_update AFTER UPDATE ON chezhi_cards
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT
    EXECUTE FUNCTION chezhi_perf_projection.maintain();
CREATE TRIGGER chezhi_perf_projection_delete AFTER DELETE ON chezhi_cards
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT
    EXECUTE FUNCTION chezhi_perf_projection.maintain();
CREATE INDEX chezhi_perf_expiry_boundary ON public.chezhi_cards (expires) WHERE NOT revoked AND expires IS NOT NULL;
COMMIT;
