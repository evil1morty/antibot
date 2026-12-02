# Third-party notices

## Code and methods

- **JA4** (TLS client fingerprint), specification by FoxIO, BSD 3-Clause.
  Implemented from the spec in `internal/fp`.
- **JA4T** (TCP fingerprint), part of JA4+, covered by the
  [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md),
  which permits non-commercial use. If you run antibot commercially, set
  `tcp_fingerprinting` to `0` or obtain a license from FoxIO.
- **CreepJS** lie probes, adapted in `internal/challenge/page.js`
  (native name, descriptor shape, illegal invocation, Proxy cycle).
  Copyright (c) 2021 abrahamjuliot, MIT License,
  https://github.com/abrahamjuliot/creepjs.
- **CrowdSec** ideas, MIT License, https://github.com/crowdsecurity:
  the CPU-architecture probe (sign of a WebAssembly NaN) in
  `internal/challenge/page.js`, distinct-value leaky buckets in
  `internal/ratelimit`, and the trap and bad-bot lists fetched as feeds.

## Data

antibot ships no third-party lists. Feeds are downloaded at runtime from their
publishers; each source's license is recorded in the `feeds.license` column.
Some (for example CC BY-SA sources) carry share-alike terms that apply if you
redistribute data exported from them, such as `/export/blocklist.txt`.

`seeds/recordings.jsonl` is our own recording of real browsers and client
libraries (see `tools/recorder`). `seeds/published.jsonl` holds Safari
fingerprints compiled from public captures (tls.peet.ws captures published in
open-source projects, the FoxIO JA4+ mapping, Scrapfly's JA4 statistics); each
row names its sources.

`internal/ua/testdata/matomo.jsonl` is test data and is not built into antibot:
user agents and their labels selected by `tools/uacorpus` from the fixtures of
[Matomo device-detector](https://github.com/matomo-org/device-detector) 6.5.2,
LGPL-3.0-or-later; the license text is in `internal/ua/testdata/LICENSE.matomo`.
