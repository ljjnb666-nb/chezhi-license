WITH sales AS (
        SELECT CASE WHEN o.channel<>'test' AND o.created>=$2::numeric
            AND o.created<$3::numeric THEN floor((o.created-$2::numeric)/86400)::int END AS day,
            q.n AS cards,o.channel<>'test' AS paid,q.n::numeric*o.cents AS cents
        FROM chezhi_perf_projection.quantities q JOIN chezhi_orders o USING(ref) WHERE q.n>0
    ), rolled AS (
        SELECT grouping(day) AS summary,day,coalesce(sum(cards) FILTER (WHERE paid),0) AS cards,
            count(*) FILTER (WHERE paid) AS orders,coalesce(sum(cents) FILTER (WHERE paid),0) AS cents
        FROM sales GROUP BY GROUPING SETS ((day),())
    ), window_start AS (
        SELECT div($1::numeric,3600)*3600 AS lower
    ), exact_boundary AS (
        SELECT count(*) AS expired, count(*) FILTER (WHERE c.device='') AS unbound_expired
        FROM public.chezhi_cards c, window_start w
        WHERE NOT c.revoked AND c.expires IS NOT NULL AND c.expires>=w.lower AND c.expires<=$1::numeric
    ), statuses AS (
        SELECT coalesce(sum(n),0) AS total,
            coalesce(sum(n) FILTER (WHERE kind=0),0) AS revoked,
            coalesce(sum(n) FILTER (WHERE kind IN (2,3) AND expiry<(SELECT lower FROM window_start)),0)
                +(SELECT expired FROM exact_boundary) AS expired,
            coalesce(sum(n) FILTER (WHERE kind=1),0) AS unused,
            coalesce(sum(n) FILTER (WHERE kind=2 AND expiry>=(SELECT lower FROM window_start)),0)
                -(SELECT unbound_expired FROM exact_boundary) AS unbound
        FROM chezhi_perf_projection.status WHERE n>0
    )
    SELECT summary,day,cards,orders,cents,
        CASE WHEN summary=1 THEN total ELSE 0 END,
        CASE WHEN summary=1 THEN revoked ELSE 0 END,
        CASE WHEN summary=1 THEN expired ELSE 0 END,
        CASE WHEN summary=1 THEN unused ELSE 0 END,
        CASE WHEN summary=1 THEN unbound ELSE 0 END
    FROM rolled CROSS JOIN statuses
