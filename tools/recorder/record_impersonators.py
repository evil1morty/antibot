#!/usr/bin/env python3
"""Record what browser-impersonation libraries and plain HTTP clients send.

Requests go only to the local fpcapture server (proxies disabled). Each run
is labelled "<library>-<target>" so its JA4 / HTTP/2 / header order can be
compared with the real-browser recordings by export.py.

  pip install curl_cffi rnet requests httpx
  python3 record_impersonators.py [plain] [curl_cffi] [rnet]

capture.test must resolve to 127.0.0.1 (add it to /etc/hosts).
"""
import asyncio, os, ssl, subprocess, sys

URL = "https://capture.test:8443/r?label={label}"
for k in list(os.environ):
    if "proxy" in k.lower():
        del os.environ[k]


def log(label, ok, err=""):
    print(f"{label}: {'OK' if ok else 'FAIL ' + str(err)[:150]}", flush=True)


def curl_cffi_all():
    from curl_cffi import requests as cr
    from curl_cffi.requests import BrowserType
    for t in BrowserType:
        label = f"curl_cffi-{t.value}"
        try:
            cr.get(URL.format(label=label), impersonate=t.value, verify=False, timeout=20)
            log(label, True)
        except Exception as e:
            log(label, False, e)


async def rnet_all():
    import rnet
    enum = getattr(rnet, "Emulation", None) or getattr(rnet, "Impersonate", None)
    kwname = "emulation" if hasattr(rnet, "Emulation") else "impersonate"
    for n in [n for n in dir(enum) if not n.startswith("_") and n[0].isupper()]:
        label = f"rnet-{n}"
        try:
            c = rnet.Client(verify=False, **{kwname: getattr(enum, n)})
            resp = await c.get(URL.format(label=label))
            await resp.text()
            log(label, True)
        except Exception as e:
            log(label, False, e)


def plain_clients():
    import requests, httpx, urllib.request
    jobs = {
        "python-requests": lambda u: requests.get(u, verify=False, timeout=10),
        "python-httpx-h1": lambda u: httpx.get(u, verify=False, timeout=10),
        "python-urllib": lambda u: urllib.request.urlopen(u, context=ssl._create_unverified_context(), timeout=10).read(),
    }
    for label, fn in jobs.items():
        try:
            fn(URL.format(label=label))
            log(label, True)
        except Exception as e:
            log(label, False, e)
    for label, cmd in {
        "curl-cli": ["curl", "-sk", URL.format(label="curl-cli"), "-o", "/dev/null"],
        "wget-cli": ["wget", "-q", "--no-check-certificate", "-O", "/dev/null", URL.format(label="wget-cli")],
    }.items():
        r = subprocess.run(cmd, capture_output=True, timeout=30)
        log(label, r.returncode == 0, r.stderr[-150:])


if __name__ == "__main__":
    what = sys.argv[1:] or ["plain", "curl_cffi", "rnet"]
    if "plain" in what:
        plain_clients()
    if "curl_cffi" in what:
        curl_cffi_all()
    if "rnet" in what:
        asyncio.run(rnet_all())
