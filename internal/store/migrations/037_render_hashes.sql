-- 037: pixel truth. The challenge renders a fixed WebGL scene and hashes the
-- pixels (page and worker). CPU rasterisers draw it identically on every
-- machine, so their hashes are a small known set; real GPUs produce other
-- values whatever the renderer string says. Recorded on our own box
-- (tools/recorder) and on a real GPU for contrast:
--   SwiftShader (Chrome 114-157, every 6th major, GUI and headless): b1c420fb
--   llvmpipe (Firefox 159, GUI/headless):                           7ad9b471
--   Intel HD 520 / Direct3D11 (real GPU, not stored):               937e3ec7
CREATE TABLE render_hashes (
    hash   TEXT PRIMARY KEY,           -- lower-case hex
    kind   TEXT NOT NULL,              -- software | (future: gpu classes)
    label  TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'recorded',
    added  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
INSERT INTO render_hashes (hash, kind, label) VALUES
 ('b1c420fb', 'software', 'SwiftShader (Chrome 114-157, ANGLE Vulkan Subzero)'),
 ('7ad9b471', 'software', 'llvmpipe (Firefox 159, Mesa)');
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-gl-software-spoofed', 100, 'WebGL pixels from a software rasteriser while the renderer string names a real GPU'),
 ('js-gl-software-pixels',   40, 'WebGL pixels from a software rasteriser (renderer string hidden)'),
 ('js-gl-readback-mismatch', 40, 'the same WebGL scene hashes differently in the page and a worker (readback altered in one realm)');
