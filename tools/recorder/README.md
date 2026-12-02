# recorder

Records exact fingerprints (JA4, JA3, HTTP/2, header order) of **real browsers**
and of the **impersonation libraries** scrapers use, so antibot can:

- seed the allowlist with genuine browser tuples (no crowd noise),
- flag impersonators whose TLS is right but HTTP/2 is not (or vice versa).

Run it on Linux (a throwaway VM is ideal). Everything talks to a local capture
server; the only downloads are browser builds and Python packages.

```sh
# 1. capture server (same fp code as the proxy)
go build -o fpcapture ./cmd/fpcapture
mkdir -p rec && ./fpcapture -dir rec &
echo "127.0.0.1 capture.test" | sudo tee -a /etc/hosts

# 2. real browsers: Chrome for Testing + every Firefox major
cd tools/recorder
RECORDER_DIR=../../rec python3 record_browsers.py chrome 113 999
RECORDER_DIR=../../rec python3 record_browsers.py firefox 78 999

# 3. impersonators + plain clients
python3 -m venv /tmp/imp && /tmp/imp/bin/pip install curl_cffi rnet requests httpx
/tmp/imp/bin/python record_impersonators.py
(cd tlsclient && go mod tidy && go run .)

# 4. export and load
python3 export.py ../../rec/records.jsonl > ../../seeds/recordings.jsonl
# then rebuild antibot: seeds/*.jsonl is embedded in the binary (feed url embed://recordings.jsonl)
antibot feeds update -force recorded
```

Re-run steps 2-4 after browser releases (each run only records versions it
has not seen). Safari can only be recorded on macOS.
