#!/usr/bin/env python3
"""Record real browser fingerprints against fpcapture (Linux).

Chrome for Testing (latest build per major) and Firefox (latest release per
major) are downloaded, run headless once against https://capture.test:8443/r
and deleted. Results land in records.jsonl (written by fpcapture).

  python3 record_browsers.py chrome 113 160
  python3 record_browsers.py firefox 78 200

Environment: RECORDER_DIR (default: this directory) must contain ca.pem and
records.jsonl from fpcapture -dir.
"""
import json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, urllib.request, zipfile

DIR = os.environ.get("RECORDER_DIR", os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(DIR, "cache")
URL = "https://capture.test:8443/r?label={label}"
CA = os.path.join(DIR, "ca.pem")
UA = {"User-Agent": "antibot-recorder/1.0"}


def noproxy_env():
    return {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


def get(url, path=None):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=600) as r:
        if path is None:
            return r.read()
        with open(path, "wb") as f:
            shutil.copyfileobj(r, f)
    return path


def done_labels():
    out = set()
    try:
        for ln in open(os.path.join(DIR, "records.jsonl")):
            out.add(json.loads(ln).get("label"))
    except FileNotFoundError:
        pass
    return out


def run(cmd, timeout, env):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return r.returncode, r.stderr.decode(errors="replace")[-300:]
    except subprocess.TimeoutExpired:
        return -9, "timeout (killed)"


def chrome_builds(lo, hi):
    d = json.loads(get("https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json"))
    best = {}
    for v in d["versions"]:
        dl = [x["url"] for x in v.get("downloads", {}).get("chrome", []) if x["platform"] == "linux64"]
        major = int(v["version"].split(".")[0])
        if dl and lo <= major <= hi:
            best[major] = (v["version"], dl[0])  # ascending list: keeps the latest per major
    return [best[m] for m in sorted(best)]


def run_chrome(version, url):
    label = f"chrome-{version}"
    tmp = tempfile.mkdtemp(dir=WORK)
    try:
        zipfile.ZipFile(get(url, os.path.join(tmp, "c.zip"))).extractall(tmp)
        for root, _, files in os.walk(tmp):
            for f in files:
                if f.startswith("chrome") or f.endswith(".so"):
                    os.chmod(os.path.join(root, f), 0o755)
        binp = os.path.join(tmp, "chrome-linux64", "chrome")
        # Some builds hang in --headless=new after loading; the old headless
        # mode uses the same network stack.
        for mode in ("--headless=new", "--headless=old"):
            cmd = [binp, mode, "--no-sandbox", "--no-proxy-server", "--disable-gpu", "--no-first-run",
                   "--ignore-certificate-errors", "--host-resolver-rules=MAP capture.test 127.0.0.1",
                   f"--user-data-dir={tempfile.mkdtemp(dir=tmp)}", "--dump-dom", URL.format(label=label)]
            code, err = run(cmd, 30, noproxy_env())
            if label in done_labels():
                return 0, ""
        return code, err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def firefox_versions(lo, hi):
    html = get("https://archive.mozilla.org/pub/firefox/releases/").decode()
    best = {}
    for v in set(re.findall(r'releases/(\d+\.\d+(?:\.\d+)?)/', html)):
        major = int(v.split(".")[0])
        key = tuple(int(x) for x in v.split("."))
        if lo <= major <= hi and (major not in best or key > best[major][0]):
            best[major] = (key, v)
    return [best[m][1] for m in sorted(best)]


def run_firefox(version):
    label = f"firefox-{version}"
    tmp = tempfile.mkdtemp(dir=WORK)
    try:
        base = f"https://archive.mozilla.org/pub/firefox/releases/{version}/linux-x86_64/en-US/firefox-{version}"
        arc = None
        for ext in (".tar.xz", ".tar.bz2"):
            try:
                arc = get(base + ext, os.path.join(tmp, "ff" + ext))
                break
            except Exception:
                continue
        if not arc:
            return -1, "download failed"
        tarfile.open(arc).extractall(tmp)
        prof = os.path.join(tmp, "profile")
        os.makedirs(prof)
        subprocess.run(["certutil", "-N", "-d", f"sql:{prof}", "--empty-password"], capture_output=True)
        subprocess.run(["certutil", "-A", "-n", "capture", "-t", "C,,", "-i", CA, "-d", f"sql:{prof}"], capture_output=True)
        with open(os.path.join(prof, "user.js"), "w") as f:
            f.write('user_pref("network.dns.localDomains", "capture.test");\n'
                    'user_pref("network.proxy.type", 0);\n'
                    'user_pref("browser.shell.checkDefaultBrowser", false);\n'
                    'user_pref("app.update.enabled", false);\n'
                    'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n')
        cmd = [os.path.join(tmp, "firefox", "firefox"), "--headless", "--no-remote", "--profile", prof,
               "--screenshot", os.path.join(tmp, "s.png"), URL.format(label=label)]
        return run(cmd, 60, dict(noproxy_env(), MOZ_HEADLESS="1"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    os.makedirs(WORK, exist_ok=True)
    which, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    have = done_labels()
    if which == "chrome":
        items = [(f"chrome-{v}", lambda v=v, u=u: run_chrome(v, u)) for v, u in chrome_builds(lo, hi)]
    elif which == "firefox":
        items = [(f"firefox-{v}", lambda v=v: run_firefox(v)) for v in firefox_versions(lo, hi)]
    else:
        sys.exit("usage: record_browsers.py chrome|firefox LO HI")
    for label, fn in items:
        if label in have:
            continue
        t = time.time()
        code, err = fn()
        ok = label in done_labels()
        print(f"{label}: {'OK' if ok else 'FAIL'} ({time.time()-t:.0f}s) {'' if ok else err}", flush=True)


if __name__ == "__main__":
    main()
