LOCK TABLE public.chezhi_cards IN SHARE ROW EXCLUSIVE MODE;
TRUNCATE chezhi_perf_projection.quantities, chezhi_perf_projection.status;
INSERT INTO chezhi_perf_projection.quantities TABLE chezhi_perf_projection.expected_quantities;
INSERT INTO chezhi_perf_projection.status TABLE chezhi_perf_projection.expected_status;
DO $fixture$ BEGIN
    IF NOT chezhi_perf_projection.matches_source() THEN
        RAISE EXCEPTION 'M12 projection rebuild verification failed';
    END IF;
END $fixture$;
