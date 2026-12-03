"""Capture representative PostgreSQL plans from the benchmark fixture."""
import json
from pathlib import Path

STATUS = """CASE WHEN c.revoked THEN '已吊销'
    WHEN c.expires<={now}::numeric THEN '已过期'
    WHEN c.activated IS NULL THEN '未激活'
    WHEN c.device='' THEN '已解绑' ELSE '已激活' END"""


def capture_plans(sql, folder, label, baseline, experiment_load=None, projection=False):
    now, start, end = [int(x) for x in sql("""SELECT
        (62135596800+floor(extract(epoch FROM now())))::bigint,
        (62135596800+extract(epoch FROM (
            date_trunc('day',now() AT TIME ZONE 'Asia/Shanghai')-interval '6 days'
        ) AT TIME ZONE 'Asia/Shanghai'))::bigint,
        (62135596800+extract(epoch FROM (
            date_trunc('day',now() AT TIME ZONE 'Asia/Shanghai')+interval '1 day'
        ) AT TIME ZONE 'Asia/Shanghai'))::bigint""").split("|")]
    status = STATUS.format(now=now)
    order_filter = """WHERE o.channel='wechat'
        AND strpos(lower(o.ref COLLATE "pg_c_utf8"),'http-scale')>0"""
    cards_filter = f"""WHERE ({status})='已激活'
        AND (strpos(lower(c.prefix COLLATE "pg_c_utf8"),'abc')>0
        OR strpos(lower(c.ref COLLATE "pg_c_utf8"),'abc')>0) AND o.channel='wechat'"""
    order_fields = """o.ref,o.channel,o.created,o.days,count(*),
        count(*) FILTER (WHERE c.activated IS NOT NULL),count(*) FILTER (WHERE c.revoked),sum(o.cents)"""
    if baseline:
        queries = {
            "overview-status": f"""SELECT count(*),count(*) FILTER(WHERE state='已激活'),
                count(*) FILTER(WHERE state='未激活'),count(*) FILTER(WHERE state='已过期'),
                count(*) FILTER(WHERE state='已吊销'),count(*) FILTER(WHERE state='已解绑'),
                count(DISTINCT ref) FILTER(WHERE channel<>'test'),coalesce(sum(cents) FILTER(WHERE channel<>'test'),0)
                FROM (SELECT c.ref,o.channel,o.cents,{status} AS state
                    FROM chezhi_cards c JOIN chezhi_orders o USING(ref)) s""",
            "overview-sales": f"""SELECT floor((o.created-{start}::numeric)/86400)::int,count(*),
                count(DISTINCT o.ref),sum(o.cents) FROM chezhi_orders o JOIN chezhi_cards c USING(ref)
                WHERE o.channel<>'test' AND o.created>={start}::numeric AND o.created<{end}::numeric GROUP BY 1""",
            "orders-page": f"""SELECT {order_fields} FROM chezhi_orders o JOIN chezhi_cards c USING(ref)
                {order_filter} GROUP BY o.ref ORDER BY max(c.position) DESC LIMIT 20 OFFSET 80""",
            "orders-deep": f"""SELECT {order_fields} FROM chezhi_orders o JOIN chezhi_cards c USING(ref)
                {order_filter} GROUP BY o.ref ORDER BY max(c.position) DESC LIMIT 20 OFFSET 5000""",
        }
    else:
        page = f"""WITH page AS (
                SELECT o.ref,o.channel,o.created,o.days,o.cents,last_card.position FROM chezhi_orders o
                JOIN LATERAL (SELECT c.position FROM chezhi_cards c WHERE c.ref=o.ref
                    ORDER BY c.position DESC LIMIT 1) last_card ON true
                {order_filter} ORDER BY last_card.position DESC LIMIT 20 OFFSET {{offset}}
            )
            SELECT p.ref,p.channel,p.created,p.days,q.cards,q.activated,q.revoked,q.cards::numeric*p.cents
            FROM page p CROSS JOIN LATERAL (
                SELECT count(*) AS cards,count(*) FILTER (WHERE c.activated IS NOT NULL) AS activated,
                    count(*) FILTER (WHERE c.revoked) AS revoked FROM chezhi_cards c WHERE c.ref=p.ref
            ) q ORDER BY p.position DESC"""
        queries = {
            "overview-status": f"""SELECT count(*),
                count(*) FILTER (WHERE c.revoked),
                count(*) FILTER (WHERE NOT c.revoked AND c.expires<={now}::numeric),
                count(*) FILTER (WHERE NOT c.revoked AND (c.expires<={now}::numeric) IS NOT TRUE AND c.activated IS NULL),
                count(*) FILTER (WHERE NOT c.revoked AND (c.expires<={now}::numeric) IS NOT TRUE AND c.activated IS NOT NULL AND c.device=''),
                count(*) FILTER (WHERE NOT c.revoked AND (c.expires<={now}::numeric) IS NOT TRUE AND c.activated IS NOT NULL AND c.device<>'')
                FROM chezhi_cards c""",
            "overview-combined": f"""WITH quantities AS (
    SELECT c.ref,count(*) AS cards,
        count(*) FILTER (WHERE c.revoked) AS revoked,
        count(*) FILTER (WHERE NOT c.revoked AND c.expires<={now}::numeric) AS expired,
        count(*) FILTER (WHERE NOT c.revoked AND c.activated IS NULL) AS unused,
        count(*) FILTER (WHERE NOT c.revoked AND c.activated IS NOT NULL AND c.device='' AND (c.expires<={now}::numeric) IS NOT TRUE) AS unbound
    FROM chezhi_cards c GROUP BY c.ref
), sales AS (
    SELECT CASE WHEN o.channel<>'test' AND o.created>={start}::numeric AND o.created<{end}::numeric
        THEN floor((o.created-{start}::numeric)/86400)::int END AS day,
        q.*,o.channel<>'test' AS paid,q.cards::numeric*o.cents AS cents
    FROM quantities q JOIN chezhi_orders o USING(ref)
)
SELECT grouping(day),day,coalesce(sum(cards) FILTER (WHERE paid),0),
    count(*) FILTER (WHERE paid),coalesce(sum(cents) FILTER (WHERE paid),0),
    coalesce(sum(cards),0),coalesce(sum(revoked),0),coalesce(sum(expired),0),
    coalesce(sum(unused),0),coalesce(sum(unbound),0)
FROM sales GROUP BY GROUPING SETS ((day),())""",
            "orders-unfiltered-combined": """WITH keys AS MATERIALIZED (
    SELECT ref,max(position) AS position FROM chezhi_cards GROUP BY ref
), totals AS (
    SELECT count(*) AS n FROM keys
), page AS (
    SELECT ref,position FROM keys ORDER BY position DESC LIMIT 20
    OFFSET (SELECT (least(5::bigint,greatest(1,(n+19)/20))-1)*20 FROM totals)
), details AS (
    SELECT p.position,o.ref,o.channel,o.created,o.days,q.cards,q.activated,q.revoked,q.cards::numeric*o.cents AS cents
    FROM page p JOIN chezhi_orders o USING(ref) CROSS JOIN LATERAL (
        SELECT count(*) AS cards,count(*) FILTER (WHERE c.activated IS NOT NULL) AS activated,
            count(*) FILTER (WHERE c.revoked) AS revoked FROM chezhi_cards c WHERE c.ref=p.ref
    ) q
)
SELECT t.n,d.ref IS NOT NULL,coalesce(d.ref,''),coalesce(d.channel,''),coalesce(d.created::text,''),
    coalesce(d.days,0),coalesce(d.cards,0),coalesce(d.activated,0),coalesce(d.revoked,0),coalesce(d.cents,0)
FROM totals t LEFT JOIN details d ON true ORDER BY d.position DESC""",
            "orders-unfiltered-count": """SELECT count(*) FROM chezhi_orders o
                WHERE (''='' OR o.channel='') AND (''='' OR strpos(lower(o.ref COLLATE "pg_c_utf8"),'')>0)
                AND EXISTS (SELECT 1 FROM chezhi_cards c WHERE c.ref=o.ref)""",
            "orders-unfiltered-page": """WITH page AS (
                SELECT ref,max(position) AS position FROM chezhi_cards
                GROUP BY ref ORDER BY max(position) DESC LIMIT 20 OFFSET 80
                )
                SELECT o.ref,o.channel,o.created,o.days,q.cards,q.activated,q.revoked,q.cards::numeric*o.cents
                FROM page p JOIN chezhi_orders o USING(ref) CROSS JOIN LATERAL (
                SELECT count(*) AS cards,count(*) FILTER (WHERE c.activated IS NOT NULL) AS activated,
                count(*) FILTER (WHERE c.revoked) AS revoked FROM chezhi_cards c WHERE c.ref=p.ref
                ) q ORDER BY p.position DESC""",
            "orders-unfiltered-prior": page.replace(order_filter, "").format(offset=80),
            "overview-sales": f"""WITH quantities AS (SELECT ref,count(*) AS cards FROM chezhi_cards GROUP BY ref),
                sales AS (SELECT CASE WHEN o.created>={start}::numeric AND o.created<{end}::numeric
                    THEN floor((o.created-{start}::numeric)/86400)::int END AS day,
                    q.cards,q.cards::numeric*o.cents AS cents
                    FROM quantities q JOIN chezhi_orders o USING(ref) WHERE o.channel<>'test')
                SELECT grouping(day),day,coalesce(sum(cards),0),count(*),coalesce(sum(cents),0)
                FROM sales GROUP BY GROUPING SETS ((day),())""",
            "orders-page": page.format(offset=80),
            "orders-deep": page.format(offset=5000),
        }
    if not baseline:
        # Experimental exact projections only: never replace the live SQL
        # until correctness and repeated strict concurrent HTTP gates pass.
        # Split: narrower per-order hash aggregate plus independent status scan.
        queries["overview-experiment-split"] = f"""WITH quantities AS (
            SELECT ref,count(*) AS cards FROM chezhi_cards GROUP BY ref
        ), sales AS (
            SELECT CASE WHEN o.channel<>'test' AND o.created>={start}::numeric
                AND o.created<{end}::numeric THEN floor((o.created-{start}::numeric)/86400)::int END AS day,
                q.cards,o.channel<>'test' AS paid,q.cards::numeric*o.cents AS cents
            FROM quantities q JOIN chezhi_orders o USING(ref)
        ), rolled AS (
            SELECT grouping(day) AS summary,day,coalesce(sum(cards) FILTER (WHERE paid),0) AS cards,
                count(*) FILTER (WHERE paid) AS orders,coalesce(sum(cents) FILTER (WHERE paid),0) AS cents
            FROM sales GROUP BY GROUPING SETS ((day),())
        ), statuses AS (
            SELECT count(*) AS total,count(*) FILTER (WHERE revoked) AS revoked,
                count(*) FILTER (WHERE NOT revoked AND expires<={now}::numeric) AS expired,
                count(*) FILTER (WHERE NOT revoked AND activated IS NULL) AS unused,
                count(*) FILTER (WHERE NOT revoked AND activated IS NOT NULL AND device=''
                    AND (expires<={now}::numeric) IS NOT TRUE) AS unbound
            FROM chezhi_cards
        )
        SELECT summary,day,cards,orders,cents,
            CASE WHEN summary=1 THEN total ELSE 0 END,
            CASE WHEN summary=1 THEN revoked ELSE 0 END,
            CASE WHEN summary=1 THEN expired ELSE 0 END,
            CASE WHEN summary=1 THEN unused ELSE 0 END,
            CASE WHEN summary=1 THEN unbound ELSE 0 END
        FROM rolled CROSS JOIN statuses"""
        # Join-first: group the card facts directly by day and count distinct
        # paid orders; trades the per-ref hash stage for a distinct aggregate.
        queries["overview-experiment-join-first"] = f"""WITH sales AS (
            SELECT CASE WHEN o.channel<>'test' AND o.created>={start}::numeric
                AND o.created<{end}::numeric THEN floor((o.created-{start}::numeric)/86400)::int END AS day,
                c.ref,o.channel<>'test' AS paid,o.cents,c.revoked,c.expires,c.activated,c.device
            FROM chezhi_cards c JOIN chezhi_orders o USING(ref)
        )
        SELECT grouping(day),day,count(*) FILTER (WHERE paid),
            count(DISTINCT ref) FILTER (WHERE paid),coalesce(sum(cents::numeric) FILTER (WHERE paid),0),
            count(*),count(*) FILTER (WHERE revoked),
            count(*) FILTER (WHERE NOT revoked AND expires<={now}::numeric),
            count(*) FILTER (WHERE NOT revoked AND activated IS NULL),
            count(*) FILTER (WHERE NOT revoked AND activated IS NOT NULL AND device=''
                AND (expires<={now}::numeric) IS NOT TRUE)
        FROM sales GROUP BY GROUPING SETS ((day),())"""
        def projected(query):
            # The server consumes status buckets only from the summary row,
            # and consumes sales data only for valid day rows and the summary.
            # Compare as sets of ordered JSON arrays, not planner row ordering.
            normalized = ("SELECT COALESCE(jsonb_agg(jsonb_build_array(summary,day,cards,orders,cents,"
                          "CASE WHEN summary=1 THEN total ELSE 0 END,"
                          "CASE WHEN summary=1 THEN revoked ELSE 0 END,"
                          "CASE WHEN summary=1 THEN expired ELSE 0 END,"
                          "CASE WHEN summary=1 THEN unused ELSE 0 END,"
                          "CASE WHEN summary=1 THEN unbound ELSE 0 END) "
                          "ORDER BY summary,day NULLS LAST),'[]'::jsonb)::text "
                          "FROM (" + query + ") AS rows(summary,day,cards,orders,cents,total,revoked,expired,unused,unbound) "
                          "WHERE summary=1 OR day IS NOT NULL")
            return normalized
        reference = queries["overview-combined"]
        for name in ("overview-experiment-split", "overview-experiment-join-first"):
            # One statement gives both sides exactly the same MVCC snapshot.
            equivalent = sql("SELECT ((" + projected(reference) + ")::jsonb = (" +
                             projected(queries[name]) + ")::jsonb)::text")
            if equivalent != "true":
                raise AssertionError("overview projection experiment differs: " + name)
            print("OVERVIEW_EXPERIMENT_PARITY PASS " + name, flush=True)
    queries["cards-search-count"] = f"""SELECT (SELECT count(*) FROM chezhi_cards),count(*)
        FROM chezhi_cards c JOIN chezhi_orders o USING(ref) {cards_filter}"""
    queries["cards-unfiltered-count"] = ("SELECT (SELECT count(*) FROM chezhi_cards),count(*) "
                                          "FROM chezhi_cards c JOIN chezhi_orders o USING(ref)"
                                          if baseline else "SELECT count(*) FROM chezhi_cards")
    queries["cards-search-deep"] = f"""SELECT c.id,c.hash,c.prefix,c.days,c.ref,o.channel,o.cents,c.created,
        c.activated,c.expires,c.device,c.revoked FROM chezhi_cards c JOIN chezhi_orders o USING(ref) {cards_filter}
        ORDER BY c.position DESC LIMIT 20 OFFSET 10000"""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    def record_plan(name, query):
        plan = json.loads(sql("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query))
        output = {"query": query, "plan": plan}
        (folder / f"{label}-{name}.json").write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        result = plan[0]
        root = result["Plan"]
        print(f"PLAN {label} {name} execution_ms={result['Execution Time']:.2f} "
              f"shared_hit={root.get('Shared Hit Blocks',0)} read={root.get('Shared Read Blocks',0)} "
              f"temp_written={root.get('Temp Written Blocks',0)}", flush=True)

    for name, query in queries.items():
        record_plan(name, query)

    if projection:
        candidates = Path(__file__).resolve().parent / "m12-projection"
        overview = (candidates / "overview.sql").read_text()
        for token, value in zip(("$1", "$2", "$3"), (now, start, end), strict=True):
            overview = overview.replace(token, str(value))
        record_plan("overview-projection-runtime", overview)
        record_plan("orders-projection-runtime", (candidates / "orders.sql").read_text().replace("$1", "5"))
    elif not baseline:
        # Only the disposable benchmark database, after the strict HTTP load.
        # Never force an index scan or change production schema. Visibility-map
        # coverage after normal writes and after vacuum are distinct cases.
        index = "chezhi_perf_overview_covering_fixture"
        reference = queries["overview-combined"]
        before = sql(projected(reference))
        if experiment_load:
            experiment_load("reference-before")
        sql("CREATE INDEX " + index + " ON chezhi_cards (ref) "
            "INCLUDE (revoked,expires,activated,device)")
        try:
            print("OVERVIEW_INDEX_EXPERIMENT bytes=" + sql(
                "SELECT pg_relation_size('chezhi_perf_overview_covering_fixture')::text"), flush=True)
            sql("ANALYZE chezhi_cards")
            if sql(projected(reference)) != before:
                raise AssertionError("overview covering index changed projection")
            for trial in range(1, 4):
                record_plan(f"overview-covering-dirty-{trial}", reference)
            if experiment_load:
                experiment_load("covering-dirty")
            sql("VACUUM (ANALYZE) chezhi_cards")
            if sql(projected(reference)) != before:
                raise AssertionError("overview vacuum changed projection")
            for trial in range(1, 4):
                record_plan(f"overview-covering-vacuumed-{trial}", reference)
            if experiment_load:
                experiment_load("covering-vacuumed")
        finally:
            sql("DROP INDEX " + index)
        if sql(projected(reference)) != before:
            raise AssertionError("overview index removal changed projection")
        if experiment_load:
            experiment_load("reference-after")
        print("OVERVIEW_INDEX_EXPERIMENT PASS exact projection; fixture index removed", flush=True)
        projection_experiment(sql, projected, reference, record_plan, now, start, end)


def projection_experiment(sql, projected, reference, record_plan, now, start, end):
    """Disposable-only exact, transactionally maintained projection prototype.

    The order quantity and status histogram are updated in the same transaction
    as card mutations. Expiration is still evaluated at query time, not cached.
    No production tables, grants, migration or server query are changed.
    """
    database = sql("SELECT current_database()")
    if not database.startswith("chezhi_server_"):
        raise AssertionError("projection experiment requires disposable database")

    setup = """
    BEGIN;
    LOCK TABLE chezhi_cards IN SHARE ROW EXCLUSIVE MODE;
    CREATE SCHEMA chezhi_perf_projection;
    CREATE TABLE chezhi_perf_projection.quantities(ref text PRIMARY KEY,n bigint NOT NULL);
    CREATE TABLE chezhi_perf_projection.status(kind integer NOT NULL,expiry numeric NOT NULL,
        n bigint NOT NULL,PRIMARY KEY(kind,expiry));
    INSERT INTO chezhi_perf_projection.quantities
        SELECT ref,count(*) FROM chezhi_cards GROUP BY ref;
    INSERT INTO chezhi_perf_projection.status
        SELECT CASE WHEN revoked THEN 0 WHEN activated IS NULL THEN 1
                    WHEN device='' THEN 2 ELSE 3 END,
               CASE WHEN revoked OR activated IS NULL THEN 0::numeric
                    ELSE coalesce(expires,315537897600::numeric) END,
               count(*) FROM chezhi_cards GROUP BY 1,2;
    CREATE FUNCTION chezhi_perf_projection.maintain() RETURNS trigger
    LANGUAGE plpgsql SET search_path=pg_catalog,public AS $body$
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
            SELECT CASE WHEN revoked THEN 0 WHEN activated IS NULL THEN 1
                        WHEN device='''' THEN 2 ELSE 3 END AS kind,
                   CASE WHEN revoked OR activated IS NULL THEN 0::numeric
                        ELSE coalesce(expires,315537897600::numeric) END AS expiry,delta
            FROM ('||source||') d
        ), changed AS (
            INSERT INTO chezhi_perf_projection.status(kind,expiry,n)
            SELECT kind,expiry,sum(delta) FROM facts GROUP BY kind,expiry
                HAVING sum(delta)<>0 ORDER BY kind,expiry
            ON CONFLICT(kind,expiry) DO UPDATE SET n=status.n+excluded.n RETURNING n
        ) SELECT coalesce(bool_or(n<0),false) FROM changed' INTO negative;
        IF negative THEN RAISE EXCEPTION 'negative projected status'; END IF;
        RETURN NULL;
    END; $body$;
    CREATE TRIGGER chezhi_perf_projection_insert AFTER INSERT ON chezhi_cards
        REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT
        EXECUTE FUNCTION chezhi_perf_projection.maintain();
    CREATE TRIGGER chezhi_perf_projection_update AFTER UPDATE ON chezhi_cards
        REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT
        EXECUTE FUNCTION chezhi_perf_projection.maintain();
    CREATE TRIGGER chezhi_perf_projection_delete AFTER DELETE ON chezhi_cards
        REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT
        EXECUTE FUNCTION chezhi_perf_projection.maintain();
    COMMIT;
    """
    cleanup = """BEGIN;
    DROP TRIGGER chezhi_perf_projection_insert ON chezhi_cards;
    DROP TRIGGER chezhi_perf_projection_update ON chezhi_cards;
    DROP TRIGGER chezhi_perf_projection_delete ON chezhi_cards;
    DROP SCHEMA chezhi_perf_projection CASCADE;
    COMMIT;"""
    candidate = f"""WITH sales AS (
        SELECT CASE WHEN o.channel<>'test' AND o.created>={start}::numeric
            AND o.created<{end}::numeric THEN floor((o.created-{start}::numeric)/86400)::int END AS day,
            q.n AS cards,o.channel<>'test' AS paid,q.n::numeric*o.cents AS cents
        FROM chezhi_perf_projection.quantities q JOIN chezhi_orders o USING(ref) WHERE q.n>0
    ), rolled AS (
        SELECT grouping(day) AS summary,day,coalesce(sum(cards) FILTER (WHERE paid),0) AS cards,
            count(*) FILTER (WHERE paid) AS orders,coalesce(sum(cents) FILTER (WHERE paid),0) AS cents
        FROM sales GROUP BY GROUPING SETS ((day),())
    ), statuses AS (
        SELECT coalesce(sum(n),0) AS total,
            coalesce(sum(n) FILTER (WHERE kind=0),0) AS revoked,
            coalesce(sum(n) FILTER (WHERE kind IN (2,3) AND expiry<={now}::numeric),0) AS expired,
            coalesce(sum(n) FILTER (WHERE kind=1),0) AS unused,
            coalesce(sum(n) FILTER (WHERE kind=2 AND expiry>{now}::numeric),0) AS unbound
        FROM chezhi_perf_projection.status WHERE n>0
    )
    SELECT summary,day,cards,orders,cents,
        CASE WHEN summary=1 THEN total ELSE 0 END,
        CASE WHEN summary=1 THEN revoked ELSE 0 END,
        CASE WHEN summary=1 THEN expired ELSE 0 END,
        CASE WHEN summary=1 THEN unused ELSE 0 END,
        CASE WHEN summary=1 THEN unbound ELSE 0 END
    FROM rolled CROSS JOIN statuses"""

    def equality():
        return "SELECT ((" + projected(reference) + ")::jsonb = (" + projected(candidate) + ")::jsonb)::text"

    sql(setup)
    try:
        sql("ANALYZE chezhi_perf_projection.quantities; ANALYZE chezhi_perf_projection.status")
        if sql(equality()) != "true":
            raise AssertionError("projection initial parity")
        print("OVERVIEW_PROJECTION rows=" + sql(
            "SELECT (SELECT count(*) FROM chezhi_perf_projection.quantities)||'|'||"
            "(SELECT count(*) FROM chezhi_perf_projection.status)"), flush=True)
        for trial in range(1, 4):
            record_plan(f"overview-projection-{trial}", candidate)
        # Mutate a dedicated order and card in one transaction, including
        # active, unbound, revoked, delete and rollback. Each check shares
        # a statement snapshot with its reference and reads its own writes.
        ref = "'perf-projection-exclusive-fixture'"
        insert_order = f"INSERT INTO chezhi_orders(ref,channel,cents,days,created) VALUES ({ref},'wechat',123,1,{now}-86400)"
        insert_card = f"""INSERT INTO chezhi_cards(id,hash,prefix,ref,created,days,device,revoked)
            SELECT left(h,24),h,'ABCDE',{ref},{now}-86400,1,'',false
            FROM (SELECT repeat('c',64) AS h) x"""
        where = f" WHERE ref={ref}"
        steps = [insert_order, insert_card,
                 f"UPDATE chezhi_cards SET activated={now}-86400,expires={now},device=repeat('b',64)" + where,
                 f"UPDATE chezhi_cards SET activated={now},expires={now}+86400,device=repeat('b',64)" + where,
                 "UPDATE chezhi_cards SET device=''" + where,
                 "UPDATE chezhi_cards SET revoked=true" + where,
                 "DELETE FROM chezhi_cards" + where,
                 "DELETE FROM chezhi_orders" + where]
        transaction = "BEGIN;" + ";".join(step + ";" + equality() for step in steps) + ";ROLLBACK;"
        checks = sql(transaction).splitlines()
        if checks != ["true"] * len(steps) or sql(equality()) != "true":
            raise AssertionError("projection mutation/rollback parity")
        # Verify actual rollback of changed counts, not just a net-zero batch.
        check = sql("BEGIN;UPDATE chezhi_cards SET revoked=NOT revoked WHERE ref='http-scale-1';"
                    + equality() + ";ROLLBACK;").splitlines()
        if check != ["true"] or sql(equality()) != "true":
            raise AssertionError("projection rollback parity")
        # Check committed deltas from a new psql connection and restore the
        # exact original boolean values with the inverse update.
        sql("UPDATE chezhi_cards SET revoked=NOT revoked WHERE ref='http-scale-1'")
        try:
            if sql(equality()) != "true":
                raise AssertionError("projection committed update parity")
        finally:
            sql("UPDATE chezhi_cards SET revoked=NOT revoked WHERE ref='http-scale-1'")
        if sql(equality()) != "true":
            raise AssertionError("projection restored update parity")
        print("OVERVIEW_PROJECTION_PARITY PASS initial expiry boundary mutation delete rollback commit", flush=True)
    finally:
        sql(cleanup)

