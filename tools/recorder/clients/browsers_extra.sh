#!/bin/bash
# Latest Edge / Brave / Opera / Vivaldi (.deb extracted, not installed) and
# Playwright's Chromium / Firefox / WebKit, each run once against fpcapture.
# Labels: browser-<name>-<version> (real browsers, allowlisted by export.py)
# and playwright-<engine>-<version> (informational).
set -u
W=${W:-/tmp/browsers_extra}; mkdir -p "$W"; cd "$W"
REC=${REC:-$OLDPWD/../../../rec/records.jsonl}
URL="https://capture.test:8443/r?label="
noproxy() { env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy "$@"; }

E=$(curl -sL https://packages.microsoft.com/repos/edge/pool/main/m/microsoft-edge-stable/ | grep -oE 'microsoft-edge-stable_[0-9.]+-1_amd64\.deb' | sort -V | tail -1)
B=$(curl -sL https://api.github.com/repos/brave/brave-browser/releases/latest | grep -oE 'https://[^"]+brave-browser_[0-9.]+_amd64\.deb' | head -1)
V=$(curl -sL https://repo.vivaldi.com/archive/deb/dists/stable/main/binary-amd64/Packages | grep -oE 'pool/main/vivaldi-stable_[0-9.]+-1_amd64\.deb' | sort -V | tail -1)
OV=$(curl -sL https://download3.operacdn.com/pub/opera/desktop/ | grep -oE 'href="[0-9.]+/"' | grep -oE '[0-9.]+' | sort -V | tail -1)
declare -A DEBS=(
  [edge]="https://packages.microsoft.com/repos/edge/pool/main/m/microsoft-edge-stable/$E"
  [brave]="$B"
  [vivaldi]="https://repo.vivaldi.com/archive/deb/$V"
  [opera]="https://download3.operacdn.com/pub/opera/desktop/$OV/linux/opera-stable_${OV}_amd64.deb"
)
for name in edge brave vivaldi opera; do
  d=$W/$name; rm -rf "$d"; mkdir -p "$d"
  curl -sL -m 600 -o "$d/p.deb" "${DEBS[$name]}" && dpkg-deb -x "$d/p.deb" "$d/x" 2>/dev/null
  bin=$(find "$d/x" -type f \( -name msedge -o -name brave -o -name vivaldi-bin -o -name opera \) | head -1)
  ver=$(basename "${DEBS[$name]}" | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)
  if [ -z "$bin" ]; then echo "$name: no binary"; continue; fi
  noproxy timeout 30 "$bin" --headless=new --no-sandbox --no-proxy-server --disable-gpu --no-first-run \
    --ignore-certificate-errors --host-resolver-rules="MAP capture.test 127.0.0.1" \
    --user-data-dir="$d/profile" --dump-dom "${URL}browser-$name-$ver" >/dev/null 2>&1
  grep -q "browser-$name-$ver" "$REC" && echo "$name $ver: OK" || echo "$name $ver: FAIL"
  rm -rf "$d"
done

mkdir -p "$W/pw" && cd "$W/pw" && (test -d node_modules/playwright || npm install --silent playwright >/dev/null 2>&1)
npx playwright install chromium firefox webkit >/dev/null 2>&1
sudo npx playwright install-deps webkit >/dev/null 2>&1
cat > run.mjs <<'JS'
for (const k of Object.keys(process.env)) if (k.toLowerCase().includes("proxy")) delete process.env[k];
import { chromium, firefox, webkit } from "playwright";
for (const [name, bt] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]]) {
  try {
    const b = await bt.launch({ args: name === "chromium" ? ["--host-resolver-rules=MAP capture.test 127.0.0.1"] : [] });
    const p = await (await b.newContext({ ignoreHTTPSErrors: true })).newPage();
    await p.goto(`https://capture.test:8443/r?label=playwright-${name}-${b.version()}`, { timeout: 20000 });
    console.log(`playwright ${name} ${b.version()}: OK`);
    await b.close();
  } catch (e) { console.log(`playwright ${name}: FAIL ${String(e).slice(0, 150)}`); }
}
JS
node run.mjs
