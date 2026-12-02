-- 004: per-bot action overrides (your intent beats catalogue categories).
-- Matched by (feed, ext_id) as stored in bots; feed '*' matches any feed.
-- Precedence for a request: override > deny > verified allow_verified > allow > fake-goodbot > score.
CREATE TABLE bot_overrides (
    feed   TEXT NOT NULL,
    ext_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow_verified','allow','deny','score')),
    note   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (feed, ext_id)
);

INSERT INTO bot_overrides (feed, ext_id, action, note) VALUES
 ('arcjet-bots', 'slack-crawler',          'allow', 'link previews in Slack'),
 ('arcjet-bots', 'slack-image-proxy',      'allow', ''),
 ('arcjet-bots', 'facebook-share-crawler', 'allow', 'link previews (facebookexternalhit)'),
 ('arcjet-bots', 'whatsapp-crawler',       'allow', ''),
 ('arcjet-bots', 'twitter-crawler',        'allow', ''),
 ('arcjet-bots', 'linkedin-crawler',       'allow', ''),
 ('arcjet-bots', 'discord-crawler',        'allow', ''),
 ('arcjet-bots', 'telegram-crawler',       'allow', ''),
 ('arcjet-bots', 'ahrefs-crawler',         'deny',  'SEO crawler despite search-engine tag'),
 ('arcjet-bots', 'semrush-crawler',        'deny',  'SEO crawler');

-- Bot patterns are now stored with their source's own semantics
-- (case, boundaries); re-download catalogues.
UPDATE feeds SET etag = '', last_modified = '', last_success = NULL WHERE kind = 'bots';
UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'data_version';
