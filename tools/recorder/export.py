#!/usr/bin/env python3
"""Turn fpcapture's records.jsonl into seeds/recordings.jsonl for the
"recorded" feed.

Real browsers (labels chrome-*/firefox-*) -> kind browser, allowlist seed.
Impersonators (curl_cffi-*, rnet-*, tls-client-*) and plain clients:
  * tuple (ja4_stable, h2) identical to a real recording        -> unknown (perfect copy)
  * plain clients                                                -> library
  * profiles that claim no browser (okhttp, app profiles)        -> tool
  * claims a browser but uses an ALPN no browser sends on TCP     -> tool
  * any other browser claim (versions we did not record, Safari,
    iOS, Android...): may be an exact copy, so never penalised    -> unknown

  python3 export.py records.jsonl > recordings.jsonl
"""
import json, re, sys
from collections import defaultdict

recs = [json.loads(l) for l in open(sys.argv[1] if len(sys.argv) > 1 else "records.jsonl")]


def norm_h2(s):
    """Drop HTTP/2 GREASE settings (id 0x?a?a, random per connection in Chrome)."""
    head, sep, rest = s.partition("|")
    if not sep:
        return s
    keep = [kv for kv in head.split(";") if not (kv.split(":")[0].isdigit() and int(kv.split(":")[0]) & 0x0F0F == 0x0A0A)]
    return ";".join(keep) + "|" + rest


def tup(r):
    return (r["tls"]["ja4_stable"], norm_h2((r.get("http") or {}).get("akamai", "")))


REAL = re.compile(r"^((chrome|firefox)-\d|browser-(edge|brave|vivaldi|opera)-)")
real = [r for r in recs if REAL.match(r.get("label", ""))]
real_tuples = {tup(r) for r in real}
real_h2 = {t[1] for t in real_tuples}
real_h2_by_ja4 = defaultdict(set)
for r in real:
    real_h2_by_ja4[tup(r)[0]].add(tup(r)[1])

rows, seen = [], set()
for r in real:
    lab = r["label"]
    if lab in seen:
        continue
    seen.add(lab)
    fam = "gecko" if lab.startswith("firefox") else "chromium"
    rows.append({"label": lab, "kind": "browser", "family": fam, "allow": True,
                 "ua": r["ua"].replace("HeadlessChrome/", "Chrome/"),
                 "ja4": r["tls"]["ja4"], "ja4_stable": r["tls"]["ja4_stable"], "ja4_r": r["tls"].get("ja4_r", ""),
                 "ja3": r["tls"]["ja3"] if fam == "gecko" else "",  # Chrome permutes extensions
                 "h2": tup(r)[1], "header_order": ",".join((r.get("http") or {}).get("header_order") or [])})

claims_browser = re.compile(r"(?i)chrome|edge|firefox|opera|brave|safari|ios|ipad|tor")
claims_recorded = re.compile(r"(?i)chrome|edge|firefox")
groups = defaultdict(list)
for r in recs:
    lab = r.get("label", "")
    if re.match(r"^(curl_cffi|rnet|tls-client|python|curl-cli|wget-cli|lib-|imp-|playwright-)", lab):
        groups[(tup(r), r["tls"]["ja4"], r["tls"]["ja3"])].append(lab)

for (t, ja4, ja3), labels in groups.items():
    labels = sorted(set(labels))
    joined = " ".join(labels)
    if labels[0].startswith("playwright-"):
        kind, note = "unknown", "automation-framework browser build (informational)"
    elif t in real_tuples:
        kind, note = "unknown", "perfect copy of a real browser recording"
    elif re.match(r"^(python|curl-cli|wget-cli|lib-)", labels[0]):
        kind, note = "library", "plain HTTP client"
    elif not claims_browser.search(joined):
        kind, note = "tool", "app/library impersonation profile"
    elif claims_browser.search(joined) and ja4[8:10] in ("h3", "00"):
        kind, note = "tool", "browser claim with an ALPN no browser sends over TCP"
    # Other browser-claiming profiles may copy versions we did not record
    # (Chrome < 113, Android, ESR...): never penalise them -> unknown below.
    else:
        kind, note = "unknown", "could not verify against a real recording"
    rows.append({"label": labels[0], "kind": kind, "family": "", "allow": False,
                 "ja4": ja4, "ja4_stable": t[0], "ja3": ja3 if kind != "unknown" else "", "h2": t[1],
                 "note": f"{note}: {', '.join(labels[:6])}{' ...' if len(labels) > 6 else ''}"})

for r in rows:
    print(json.dumps(r, separators=(",", ":")))
k = defaultdict(int)
for r in rows:
    k[r["kind"]] += 1
print("rows", len(rows), dict(k), file=sys.stderr)
