-- 023: the recordings ship inside the binary (package seeds), so the feed no
-- longer depends on the working directory. file:// still works for your own.
UPDATE feeds SET url = 'embed://recordings.jsonl', etag = '', last_modified = ''
    WHERE name = 'recorded' AND url = 'file://seeds/recordings.jsonl';
