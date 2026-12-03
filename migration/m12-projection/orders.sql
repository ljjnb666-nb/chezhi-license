WITH totals AS (
    SELECT count(*) AS n FROM chezhi_perf_projection.quantities WHERE n>0
), target AS (
    SELECT n,(least($1::bigint,greatest(1,(n+19)/20))-1)*20 AS skip FROM totals
), recent AS MATERIALIZED (
    SELECT ref,max(position) AS position
    FROM (SELECT ref,position FROM chezhi_cards ORDER BY position DESC LIMIT 4096) AS prefix
    GROUP BY ref
), source AS MATERIALIZED (
    SELECT (SELECT count(*) FROM recent)>=least(n,skip+20) AS use_recent FROM target
), page AS (
    SELECT ref,position FROM (
        SELECT r.ref,r.position FROM recent r WHERE (SELECT use_recent FROM source)
        UNION ALL
        SELECT c.ref,max(c.position) AS position FROM chezhi_cards c
        WHERE NOT (SELECT use_recent FROM source) GROUP BY c.ref
    ) candidates ORDER BY position DESC LIMIT 20
    OFFSET (SELECT skip FROM target)
), details AS (
    SELECT p.position,o.ref,o.channel,o.created,o.days,q.cards,q.activated,q.revoked,q.cards::numeric*o.cents AS cents
    FROM page p JOIN chezhi_orders o USING(ref) CROSS JOIN LATERAL (
        SELECT count(*) AS cards,count(*) FILTER (WHERE c.activated IS NOT NULL) AS activated,
            count(*) FILTER (WHERE c.revoked) AS revoked FROM chezhi_cards c WHERE c.ref=p.ref
    ) q
)
SELECT t.n,d.ref IS NOT NULL,coalesce(d.ref,''),coalesce(d.channel,''),coalesce(d.created::text,''),
    coalesce(d.days,0),coalesce(d.cards,0),coalesce(d.activated,0),coalesce(d.revoked,0),coalesce(d.cents,0)
FROM totals t LEFT JOIN details d ON true ORDER BY d.position DESC
