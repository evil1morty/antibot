-- 030: more challenge checks (ideas from openfingerprint, MIT; verified on
-- Chrome 158: the old error.stack CDP getter no longer fires, the
-- prepareStackTrace form does). Soft ones stay below signal_fail_at (60).
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-engine-mismatch',   100, 'JS engine (V8/SpiderMonkey/JSC, from an error message) differs from the UA family'),
 ('js-uadata-fake',       100, 'navigator.userAgentData is not a real NavigatorUAData'),
 ('js-stealth-iframe',     80, 'a never-attached iframe has a window (puppeteer stealth)'),
 ('js-features-missing',   60, 'Chromium 110+ UA without CompressionStream/Navigation/Highlight'),
 ('js-platform-mismatch',  60, 'navigator.platform disagrees with the UA operating system'),
 ('js-ch-ua-mismatch',     60, 'Sec-CH-UA header brands differ from navigator.userAgentData brands'),
 ('js-canvas-noise',       30, 'two identical canvas reads differ (noise-injecting anti-detect browser)'),
 ('js-lang-mismatch',      20, 'navigator.languages[0] differs from the first Accept-Language tag');
