"""Verify the experimental SQL against the current queries in a disposable PG18 database."""
import os
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def current_query(name):
    source = (ROOT / "cmd" / "chezhi-server" / "postgres_dashboard.go").read_text(encoding="utf-8")
    return re.search(rf"const {name} = `([\s\S]+?)`", source).group(1)


def compare(reference, candidate, label):
    return f"""DO $fixture$
    BEGIN
        IF EXISTS (
            WITH a AS (SELECT row_number() OVER () AS pos,q.* FROM ({reference}) q),
                 b AS (SELECT row_number() OVER () AS pos,q.* FROM ({candidate}) q)
            (TABLE a EXCEPT ALL TABLE b) UNION ALL (TABLE b EXCEPT ALL TABLE a)
        ) THEN RAISE EXCEPTION '{label} differs'; END IF;
    END $fixture$;"""


def order_checks(label, pages):
    baseline = current_query("ordersUnfilteredPageSQL")
    candidate = (HERE / "orders.sql").read_text()
    return [compare(baseline.replace("$1", str(page)), candidate.replace("$1", str(page)),
                    f"{label} order page {page}") for page in pages]


def overview_checks():
    baseline = current_query("overviewCombinedSQL")
    candidate = (HERE / "overview.sql").read_text()
    fields = "g,day,cards,orders,cents,total,revoked,expired,unused,unbound"
    output = "g,day,cards,orders,cents," + ",".join(
        f"CASE WHEN g=1 THEN {name} END AS {name}"
        for name in ("total", "revoked", "expired", "unused", "unbound"))
    checks = []
    for instant in ("63931766399.999999998", "63931766399.999999999", "63931766400",
                    "63931766400.000000001", "63931769999.999999999", "63931856400"):
        def projected(query):
            bound = query.replace("$1", instant).replace("$2", "63931248000").replace("$3", "63931939200")
            return f"SELECT {output} FROM ({bound}) AS p({fields}) ORDER BY g, day NULLS FIRST"
        checks.append(compare(projected(baseline), projected(candidate), f"overview at {instant}"))
    return checks


SCALE = """
INSERT INTO chezhi_orders(ref,channel,cents,days,created)
SELECT 'scale-'||i, CASE WHEN i%3=0 THEN 'test' ELSE 'wechat' END, 110, 30, 63931679999
FROM generate_series(1,10000) i;
INSERT INTO chezhi_cards(id,hash,prefix,ref,created,days,activated,expires,device,revoked)
SELECT left(h,24),h,'ABCDE','scale-'||((i-1)/10+1),63931679999,30,
    CASE WHEN i%3=0 THEN 63931679999+i/1000000000::numeric END,
    CASE WHEN i%3=0 THEN 63934271999+i/1000000000::numeric END,
    CASE WHEN i%3=0 THEN repeat('a',64) ELSE '' END,i%11=0
FROM generate_series(1,100000) i
CROSS JOIN LATERAL (SELECT md5('scale-a'||i)||md5('scale-b'||i) AS h) p;
INSERT INTO chezhi_orders(ref,channel,cents,days,created)
VALUES ('no-cards','wechat',12,30,63931679999);
"""

BOUNDARIES = """
INSERT INTO chezhi_orders(ref,channel,cents,days,created) VALUES
 ('boundary','wechat',173,1,63931679999), ('boundary-test','test',900,1,63931679999),
 ('boundary-perpetual','wechat',303,0,63931679999);
WITH input(card,expiry,revoked,device,ref) AS (
    VALUES (1,63931766399.999999999::numeric,false,'','boundary'),
           (2,63931766400::numeric,false,repeat('c',64),'boundary'),
           (3,63931766400.000000001::numeric,false,'','boundary'),
           (4,63931766400::numeric,true,repeat('d',64),'boundary'),
           (5,NULL::numeric,false,'','boundary-perpetual'),
           (6,63931766400::numeric,false,repeat('d',64),'boundary-test'),
           (7,63931770000::numeric,false,'','boundary')
)
INSERT INTO chezhi_cards(id,hash,prefix,ref,created,days,activated,expires,device,revoked)
SELECT left(h,24),h,'ABCDE',ref,63931679999, CASE WHEN expiry IS NULL THEN 0 ELSE 1 END,
    coalesce(expiry-86400,63931679999),expiry,device,revoked
FROM input CROSS JOIN LATERAL (SELECT md5('expiry-a'||card)||md5('expiry-b'||card) AS h) p;
UPDATE chezhi_cards SET device='',expires=expires+86400,activated=activated+86400
WHERE ref='boundary' AND expires=63931770000;
"""

CONCENTRATED = """
INSERT INTO chezhi_orders(ref,channel,cents,days,created)
VALUES ('concentrated','wechat',1,0,63931679999);
INSERT INTO chezhi_cards(id,hash,prefix,ref,created,days)
SELECT left(h,24),h,'ABCDE','concentrated',63931679999,0 FROM generate_series(1,4200) i
CROSS JOIN LATERAL (SELECT md5('cluster-a'||i)||md5('cluster-b'||i) AS h) p;
"""

RUNTIME = """
CREATE ROLE m12_projection_fixture_runtime NOLOGIN;
GRANT SELECT, UPDATE ON public.chezhi_cards TO m12_projection_fixture_runtime;
GRANT USAGE ON SCHEMA chezhi_perf_projection TO m12_projection_fixture_runtime;
GRANT SELECT ON chezhi_perf_projection.quantities, chezhi_perf_projection.status TO m12_projection_fixture_runtime;
DO $fixture$
BEGIN
    IF has_table_privilege('m12_projection_fixture_runtime','chezhi_perf_projection.status','UPDATE')
        OR has_function_privilege('m12_projection_fixture_runtime','chezhi_perf_projection.maintain()','EXECUTE')
    THEN
        RAISE EXCEPTION 'runtime has direct projection maintenance privileges';
    END IF;
END $fixture$;
BEGIN;
SET LOCAL ROLE m12_projection_fixture_runtime;
UPDATE public.chezhi_cards SET revoked=NOT revoked WHERE ref='boundary';
RESET ROLE;
"""

DRIFT = """
UPDATE chezhi_perf_projection.quantities
SET n=n+CASE WHEN ref='scale-1' THEN 1 ELSE -1 END
WHERE ref IN ('scale-1','scale-2');
UPDATE chezhi_perf_projection.status SET n=n+1
WHERE (shard,kind,expiry)=(SELECT shard,kind,expiry FROM chezhi_perf_projection.status
    WHERE n>0 ORDER BY shard,kind,expiry LIMIT 1);
DO $fixture$ BEGIN
    IF chezhi_perf_projection.matches_source() THEN
        RAISE EXCEPTION 'projection drift was not detected';
    END IF;
END $fixture$;
"""


def main():
    socket = os.environ.get("PGHOST", "")
    database = os.environ.get("PGDATABASE", "")
    if not Path(socket).is_absolute() or not re.fullmatch(r"chezhi_server_[a-z0-9_]+", database):
        raise SystemExit("expected a disposable benchmark database on a private Unix socket")
    statements = [
        (ROOT / "database" / "postgres_v1.sql").read_text(encoding="utf-8"),
        (HERE / "fixture.sql").read_text().replace("\\ir schema.sql", (HERE / "schema.sql").read_text()),
        *order_checks("empty", (1, 999999)),
        SCALE, *order_checks("distributed", (1, 5, 20, 21, 40, 500, 999999)),
        BOUNDARIES, *overview_checks(),
        RUNTIME, *overview_checks(), "ROLLBACK;",
        DRIFT, "BEGIN;", (HERE / "rebuild.sql").read_text(), "COMMIT;", *overview_checks(),
        CONCENTRATED, *order_checks("concentrated", (1, 5, 500, 501, 999999)),
        "SELECT 'M12_PROJECTION_PARITY_PASS expiry=18 order_pages=14 restricted_runtime=pass drift_rebuilt=pass';",
    ]
    subprocess.run(["psql", "-XqAt", "-w", "-v", "ON_ERROR_STOP=1"],
                   input="\n".join(statements).encode("utf-8"), check=True)


if __name__ == "__main__":
    main()
