-- The last change number given out, kept apart from the records: taking
-- MAX(seq) + 1 would give a number a second time once the record holding
-- the highest one is removed (a future purge of old tombstones), and a
-- device whose cursor is past it would never see the new change.
INSERT INTO meta(key, value)
SELECT 'seq', CAST(COALESCE(MAX(seq), 0) AS TEXT) FROM records;
