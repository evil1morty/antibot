-- 039: from the Fingerprint Pro internals review (ideas only) and its real
-- Safari 26 / Firefox 151 captures. Canvas/pixel/text noise is judged on
-- Chromium (not Brave) only: Firefox resistFingerprinting and Safari's
-- fingerprinting protection add noise on purpose.
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-plugins-fake',       60, 'navigator.plugins not genuine Plugin objects, or the pre-2021 list (Native Client)'),
 ('js-timer-fine',         60, 'performance.now() ticks finer than any browser allows (JS engine / jsdom)'),
 ('js-electron',           60, 'a Node/Electron "process" global on the page'),
 ('js-devmem-impossible', 100, 'deviceMemory is not a value any browser reports'),
 ('js-webgpu-fallback',    40, 'WebGPU offers only a fallback (software) adapter'),
 ('js-locale-mismatch',    20, 'the Intl locale''s language is not among navigator.languages');
