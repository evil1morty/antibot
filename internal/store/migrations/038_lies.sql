-- 038: lie probes (adapted from CreepJS, MIT) now feed js-tampered: Proxy-
-- wrapped natives printed "[native code]" and passed the old check. Plus
-- platform-only Chrome APIs, VM GPUs and malformed renderer strings.
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-android-desktop-apis', 60, 'Android Chrome UA but desktop-only APIs (EyeDropper/WebHID): desktop posing as a phone'),
 ('js-desktop-android-apis', 60, 'desktop Chrome UA but the Android-only Contact Picker'),
 ('js-vm-gl',                20, 'virtual-machine GPU (Basic Render Driver, VMware, VirtualBox, Parallels)'),
 ('js-gl-renderer-malformed', 60, 'WebGL renderer string with a shape no driver produces');
