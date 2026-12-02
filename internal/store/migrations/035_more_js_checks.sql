-- 035: more challenge checks from the oss-invisible wiki review (detection
-- side only). Each was run against real Chrome 157 and Firefox 159 first.
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-worker-platform-mismatch', 100, 'navigator.platform differs between the page and a Web Worker'),
 ('js-worker-devmem-mismatch',    40, 'navigator.deviceMemory differs between the page and a Web Worker'),
 ('js-worker-gl-mismatch',        60, 'WebGL renderer differs between the page and an OffscreenCanvas in a worker'),
 ('js-tz-realm-mismatch',        100, 'time zone differs between the page and a worker/iframe'),
 ('js-tz-offset-mismatch',        60, 'getTimezoneOffset on Jan 1 / Jul 1 contradicts the reported IANA zone'),
 ('js-gl-os-mismatch',           100, 'GPU renderer impossible on the UA operating system (Mesa/Apple/Mali on Windows, Direct3D elsewhere)'),
 ('js-fonts-missing-os',          60, 'Windows UA without Segoe UI and Consolas'),
 ('js-fonts-linux-on-windows',    40, 'Windows UA with Linux fonts (DejaVu/Liberation) and no Windows fonts'),
 ('js-fonts-missing-mac',         40, 'macOS UA without Helvetica Neue and Menlo'),
 ('js-mobile-no-touch',           60, 'mobile UA with maxTouchPoints 0'),
 ('js-mobile-scrollbar',          30, 'mobile UA with classic (non-overlay) scrollbars'),
 ('js-text-metrics',              30, 'text widths are not additive (seeded measureText noise)'),
 ('js-chrome-no-h264',            60, '"Google Chrome" brand without H.264 (Chromium/Chrome for Testing)'),
 ('js-tampered',                  40, 'navigator getters or natives patched in page JS'),
 ('js-perms-granted',             30, '3+ of geolocation/camera/microphone/notifications already granted'),
 ('js-automation-error',         100, 'error raised from automation-injected code'),
 ('js-activation-no-input',       30, 'user activation without any trusted input event'),
 ('js-buildid',                  100, 'Firefox navigator.buildID is not the constant every Firefox reports'),
 ('js-oscpu-mismatch',           100, 'Firefox navigator.oscpu names another OS than the UA');
