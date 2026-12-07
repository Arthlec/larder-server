-- The last change number given out, kept apart from the records: taking
-- MAX(seq) + 1 would give a number a second time once the record holding
-- the highest one is removed (a future purge of old tombstones), and a
-- device whose cursor is past it would never see the new change.
INSERT INTO meta(key, value)
SELECT 'seq', CAST(COALESCE(MAX(seq), 0) AS TEXT) FROM records;

-- Names this database for the devices that sync with it. A device keeps a
-- cursor into the changes of one database; when the name changes (a backup
-- was restored), the cursor means nothing any more and the device starts
-- over.
INSERT INTO meta(key, value) VALUES ('generation', lower(hex(randomblob(16))));
