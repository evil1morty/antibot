-- Default data. Safe to edit after first run; migrations never re-seed.

INSERT INTO settings (key, value, note) VALUES
 ('mode',                 'observe', 'observe = log only, enforce = act'),
 ('site_name',            'this site', 'shown on the challenge page'),
 ('admit_on_fingerprint', '1',  '1 = allowlisted+consistent clients skip the challenge; 0 = everyone solves once'),
 ('admit_below',          '30', 'score below this (with allowlist match) is admitted'),
 ('deny_at',              '100', 'score at/above this is declined outright'),
 ('challenge_difficulty', '16', 'PoW leading zero bits'),
 ('token_ttl_seconds',    '300', ''),
 ('clearance_hours',      '24', ''),
 ('bind_v4_bits',         '24', 'IP prefix bound into cookies; 0 = no IP binding'),
 ('bind_v6_bits',         '48', ''),
 ('signal_fail_at',       '60', 'JS signal score at which the challenge fails'),
 ('min_solve_ms',         '300', 'issue->submit faster than this adds js-too-fast'),
 ('max_failures',         '5',  'challenge failures before penalty box'),
 ('penalty_minutes',      '30', ''),
 ('learn_promote_after',  '3',  'distinct IP prefixes passing the challenge before a tuple is learned; 0 = off'),
 ('rate_rps',             '10', 'per-IP requests/second'),
 ('rate_burst',           '60', ''),
 ('goodbots_enabled',     '1',  ''),
 ('iprep_refresh_hours',  '24', ''),
 ('event_retention_days', '14', ''),
 ('log_admits',           '0',  '1 = also store admit decisions in events'),
 ('robots_txt', 'User-agent: GPTBot
Disallow: /

User-agent: ChatGPT-User
Disallow: /

User-agent: CCBot
Disallow: /

User-agent: ClaudeBot
Disallow: /

User-agent: Google-Extended
Disallow: /

User-agent: Applebot-Extended
Disallow: /

User-agent: Bytespider
Disallow: /

User-agent: PerplexityBot
Disallow: /

User-agent: meta-externalagent
Disallow: /

User-agent: *
Allow: /
', 'served at /robots.txt; empty = pass through to the site');

INSERT INTO weights (code, weight, note) VALUES
 -- network layer
 ('no-tls-fp',            100, 'connection has no TLS fingerprint'),
 ('no-http-fp',            20, 'HTTP layer not fingerprinted'),
 ('ja4-unknown',           30, 'JA4 not on allowlist'),
 ('h2-mismatch',           60, 'JA4 known but HTTP/2 fingerprint belongs to another client'),
 ('family-mismatch',       80, 'TLS/HTTP2 engine family differs from User-Agent family'),
 ('allowlist-ua-mismatch', 80, 'allowlist entry family differs from User-Agent family'),
 ('http1',                 20, 'browser UA over HTTP/1.1'),
 ('alpn-mismatch',         50, 'negotiated ALPN disagrees with the protocol spoken'),
 ('h2-partial',            20, 'HTTP/2 preamble malformed'),
 -- user agent
 ('ua-empty',             100, ''),
 ('ua-automation',        100, 'HTTP library / tooling UA'),
 ('ua-crawler',            60, 'self-declared crawler not verified'),
 ('ua-not-browser',        60, 'UA is not a recognisable browser'),
 ('fake-goodbot',         100, 'claims to be a search engine, rDNS says no'),
 -- headers
 ('hdr-no-accept',              20, ''),
 ('hdr-no-accept-language',     25, ''),
 ('hdr-no-gzip',                20, ''),
 ('hdr-chromium-no-ch-ua',      40, ''),
 ('hdr-ch-ua-version',          40, ''),
 ('hdr-ch-ua-mobile',           30, ''),
 ('hdr-ch-ua-platform',         30, ''),
 ('hdr-no-sec-fetch',           30, ''),
 ('hdr-gecko-has-ch-ua',        60, ''),
 ('hdr-webkit-has-ch-ua',       60, ''),
 -- ip reputation (scores come from ip_sources.score; this scales nothing, kept for completeness)
 ('ip-deny',               100, 'manual ip_rules deny'),
 -- challenge / JS signals
 ('js-webdriver',          100, ''),
 ('js-ua-mismatch',        100, 'JS navigator.userAgent differs from header'),
 ('js-headless-ua',        100, ''),
 ('js-no-worker',           20, ''),
 ('js-worker-ua-mismatch', 100, ''),
 ('js-worker-webdriver',   100, ''),
 ('js-worker-hwc-mismatch', 40, ''),
 ('js-worker-langs-mismatch', 30, ''),
 ('js-no-languages',        40, ''),
 ('js-outer-zero',          40, 'headless window'),
 ('js-screen-zero',         30, ''),
 ('js-software-gl',         40, 'SwiftShader / llvmpipe'),
 ('js-cdp',                 30, 'DevTools protocol attached (also fires with DevTools open)'),
 ('js-notification-permission', 30, 'headless permission quirk'),
 ('js-no-hwc',              20, ''),
 ('js-no-timezone',         10, ''),
 ('js-no-uadata',           60, 'Chromium UA without navigator.userAgentData'),
 ('js-brand-version',       40, ''),
 ('js-uadata-mobile',       40, ''),
 ('js-no-window-chrome',    30, ''),
 ('js-no-plugins',          30, ''),
 ('js-eval-len',            50, 'engine-specific eval.toString() length'),
 ('js-uadata-on-gecko',     60, ''),
 ('js-uadata-on-webkit',    60, ''),
 ('js-too-fast',            40, '');

INSERT INTO ua_rules (kind, match, pattern, note) VALUES
 -- unwanted crawlers (AI training / SEO scrapers)
 ('deny','contains','GPTBot','OpenAI training'),
 ('deny','contains','ChatGPT-User','OpenAI on-demand fetch'),
 ('deny','contains','OAI-SearchBot','OpenAI search'),
 ('deny','contains','CCBot','Common Crawl'),
 ('deny','contains','ClaudeBot','Anthropic'),
 ('deny','contains','Claude-Web','Anthropic'),
 ('deny','contains','anthropic-ai','Anthropic'),
 ('deny','contains','Bytespider','ByteDance'),
 ('deny','contains','PerplexityBot','Perplexity'),
 ('deny','contains','Perplexity-User','Perplexity'),
 ('deny','contains','Amazonbot','Amazon'),
 ('deny','contains','meta-externalagent','Meta'),
 ('deny','contains','meta-externalfetcher','Meta'),
 ('deny','contains','FacebookBot','Meta'),
 ('deny','contains','Google-CloudVertexBot','Google Vertex'),
 ('deny','contains','cohere-ai','Cohere'),
 ('deny','contains','cohere-training-data-crawler','Cohere'),
 ('deny','contains','AI2Bot','AllenAI'),
 ('deny','contains','Diffbot',''),
 ('deny','contains','ImagesiftBot',''),
 ('deny','contains','Omgilibot',''),
 ('deny','contains','omgili',''),
 ('deny','contains','Timpibot',''),
 ('deny','contains','YouBot',''),
 ('deny','contains','PanguBot',''),
 ('deny','contains','Kangaroo Bot',''),
 ('deny','contains','img2dataset',''),
 ('deny','contains','ICC-Crawler',''),
 ('deny','contains','webzio-extended',''),
 ('deny','contains','VelenPublicWebCrawler',''),
 ('deny','contains','Sidetrade',''),
 ('deny','contains','AhrefsBot','SEO'),
 ('deny','contains','SemrushBot','SEO'),
 ('deny','contains','MJ12bot','SEO'),
 ('deny','contains','DotBot','SEO'),
 ('deny','contains','PetalBot','SEO'),
 ('deny','contains','DataForSeoBot','SEO'),
 ('deny','contains','BLEXBot','SEO'),
 ('deny','contains','serpstatbot','SEO'),
 ('deny','contains','Barkrowler','SEO'),
 ('deny','contains','SeekportBot',''),
 ('deny','contains','ZoominfoBot',''),
 -- automation / libraries
 ('automation','contains','curl/',''),
 ('automation','contains','Wget/',''),
 ('automation','contains','python-requests',''),
 ('automation','contains','python-urllib',''),
 ('automation','contains','Python/',''),
 ('automation','contains','aiohttp',''),
 ('automation','contains','python-httpx',''),
 ('automation','contains','Go-http-client',''),
 ('automation','contains','Java/',''),
 ('automation','contains','okhttp',''),
 ('automation','contains','Apache-HttpClient',''),
 ('automation','contains','axios/',''),
 ('automation','contains','node-fetch',''),
 ('automation','contains','undici',''),
 ('automation','contains','libwww-perl',''),
 ('automation','contains','GuzzleHttp',''),
 ('automation','contains','Scrapy',''),
 ('automation','contains','HeadlessChrome',''),
 ('automation','contains','PhantomJS',''),
 ('automation','contains','Puppeteer',''),
 ('automation','contains','Playwright',''),
 ('automation','contains','Selenium',''),
 ('automation','contains','PostmanRuntime',''),
 ('automation','contains','insomnia',''),
 ('automation','contains','colly',''),
 ('automation','contains','Dart/',''),
 ('automation','contains','reqwest',''),
 ('automation','contains','http.rb',''),
 ('automation','contains','WindowsPowerShell',''),
 ('automation','contains','zgrab',''),
 ('automation','contains','masscan',''),
 ('automation','contains','Nmap',''),
 ('automation','contains','Nikto',''),
 ('automation','contains','sqlmap',''),
 ('automation','contains','Nuclei',''),
 ('automation','contains','HTTPie',''),
 -- generic crawler token (applies when UA is not a browser or uses "compatible;" / "+http")
 ('crawler','regex','(?i)[a-z0-9_.-]*(bot|crawler|spider|slurp|fetcher|archiver)\b','generic');

INSERT INTO good_bots (name, ua_token, suffixes) VALUES
 ('googlebot',    'Googlebot',             '.googlebot.com,.google.com,.googleusercontent.com'),
 ('google-inspect','Google-InspectionTool','.googlebot.com,.google.com'),
 ('bingbot',      'bingbot',               '.search.msn.com'),
 ('applebot',     'Applebot',              '.applebot.apple.com'),
 ('duckduckbot',  'DuckDuckBot',           '.duckduckgo.com'),
 ('yandex',       'YandexBot',             '.yandex.ru,.yandex.net,.yandex.com'),
 ('baidu',        'Baiduspider',           '.crawl.baidu.com,.crawl.baidu.jp');

INSERT INTO ip_sources (name, url, format, score) VALUES
 ('tor-exits',    'https://check.torproject.org/torbulkexitlist', 'lines', 30),
 ('aws',          'https://ip-ranges.amazonaws.com/ip-ranges.json', 'aws', 25),
 ('gcp',          'https://www.gstatic.com/ipranges/cloud.json', 'gcp', 25),
 ('digitalocean', 'https://digitalocean.com/geo/google.csv', 'csv', 25);

INSERT INTO h2_families (pseudo_order, family) VALUES
 ('m,a,s,p', 'chromium'),
 ('m,p,a,s', 'gecko'),
 ('m,s,p,a', 'webkit'),
 ('m,s,a,p', 'webkit');

INSERT INTO exempt_paths (prefix, note) VALUES
 ('/.well-known/', 'ACME, security.txt');
