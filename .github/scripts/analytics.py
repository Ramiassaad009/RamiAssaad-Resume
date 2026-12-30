"""Collects resume-site statistics from GoatCounter and saves them encrypted.

Runs in GitHub Actions. Needs two repository secrets:
  GOATCOUNTER_TOKEN  GoatCounter API key with permission to read statistics
  DASH_PASSPHRASE    passphrase that unlocks the analytics page
The result, analytics/data.json, can only be read with the passphrase.
"""
import base64, datetime as dt, hashlib, json, os, sys, time, urllib.error, urllib.parse, urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SITE = os.environ.get("GOATCOUNTER_SITE", "https://ramiassaad.goatcounter.com").rstrip("/")
TOKEN = os.environ.get("GOATCOUNTER_TOKEN", "")
PASS = os.environ.get("DASH_PASSPHRASE", "")
OUT = os.environ.get("OUT_FILE", "analytics/data.json")
RANGES = {"7": 7, "30": 30, "90": 90, "365": 365}
LISTS = ["toprefs", "campaigns", "locations", "browsers", "systems", "sizes", "languages"]
ITER = 250_000

if not TOKEN or not PASS:
    sys.exit("Missing GOATCOUNTER_TOKEN or DASH_PASSPHRASE secret.")

def get(path, **q):
    url = f"{SITE}/api/v0/{path}?{urllib.parse.urlencode(q)}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                time.sleep(0.3)  # GoatCounter allows 4 requests a second
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                # GoatCounter answers 404 when a period has no visits yet
                print(f"No data for {path} ({e.read()[:200]!r})")
                time.sleep(0.3)
                return {}
            if e.code == 429:
                time.sleep(2 + attempt * 2); continue
            if e.code in (401, 403):
                sys.exit(f"GoatCounter refused the API key ({e.code}). Check that it can read statistics.")
            print(f"GoatCounter error {e.code} for {path}: {e.read()[:300]!r}")
            raise
    raise RuntimeError(f"Too many retries for {path}")

now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0) + dt.timedelta(hours=1)
fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
data = {"ranges": {}}
for key, days in RANGES.items():
    start = (now - dt.timedelta(days=days)).replace(hour=0)
    q = {"start": fmt(start), "end": fmt(now)}
    total = get("stats/total", **q)
    r = {"total": total.get("total", 0),
         "days": [{"day": s["day"], "n": s.get("daily", 0), "h": s.get("hourly", [])} for s in total.get("stats", [])],
         "pages": [{"path": h.get("path", ""), "title": h.get("title", ""), "n": h.get("count", 0)}
                   for h in get("stats/hits", limit=50, **q).get("hits", [])]}
    for name in LISTS:
        r[name] = [{"name": s.get("name") or "(unknown)", "n": s.get("count", 0), "kind": s.get("ref_scheme")}
                   for s in get(f"stats/{name}", limit=25, **q).get("stats", [])]
    data["ranges"][key] = r

plain = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
digest = hashlib.sha256(plain).hexdigest()
try:
    with open(OUT) as f:
        if json.load(f).get("digest") == digest:
            print("No change in the statistics."); sys.exit(0)
except (FileNotFoundError, ValueError):
    pass

payload = json.dumps({"updated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **data}).encode()
salt, iv = os.urandom(16), os.urandom(12)
k = hashlib.pbkdf2_hmac("sha256", PASS.encode(), salt, ITER, 32)
ct = AESGCM(k).encrypt(iv, payload, None)
b = lambda x: base64.b64encode(x).decode()
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as f:
    json.dump({"v": 1, "iter": ITER, "salt": b(salt), "iv": b(iv), "data": b(ct), "digest": digest}, f)
print("Saved", OUT)
