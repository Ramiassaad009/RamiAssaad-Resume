"""Collects resume-site statistics from GoatCounter and saves them encrypted.

Runs in GitHub Actions. Needs two repository secrets:
  GOATCOUNTER_TOKEN  GoatCounter API key that can read statistics and export
  DASH_PASSPHRASE    passphrase that unlocks the analytics page
The result, analytics/data.json, can only be read with the passphrase.

Two kinds of data are kept:
  ranges  GoatCounter's own visitor totals for 7/30/90/365 days
  rows    every individual page open, from GoatCounter's export (needs
          "Individual pageviews" turned on and a key with Export permission).
          New opens are added to the earlier ones on every run.
"""
import base64, csv, datetime as dt, gzip, hashlib, io, json, os, sys, time, urllib.error, urllib.parse, urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SITE = os.environ.get("GOATCOUNTER_SITE", "https://ramiassaad.goatcounter.com").rstrip("/")
TOKEN = os.environ.get("GOATCOUNTER_TOKEN", "")
PASS = os.environ.get("DASH_PASSPHRASE", "")
# Key the dashboard's "Update now" button uses to read live totals. It is stored inside the
# encrypted data, so only someone with the passphrase can use it. A separate read-only key is best.
LIVE = os.environ.get("GOATCOUNTER_LIVE_TOKEN", "") or TOKEN
SKIP_EXPORT = os.environ.get("SKIP_EXPORT", "") == "true"
OUT = os.environ.get("OUT_FILE", "analytics/data.json")
RANGES = {"7": 7, "30": 30, "90": 90, "365": 365}
LISTS = ["toprefs", "campaigns", "locations", "browsers", "systems", "sizes"]
ITER = 250_000
# Secret path names for the dashboard's reset button, derived from the passphrase
TAG = hashlib.sha256(("resume-reset:" + PASS).encode()).hexdigest()[:20]
RESET, UNDO = "reset-" + TAG, "undo-" + TAG  # events may be stored with or without a leading slash

if not TOKEN or not PASS:
    sys.exit("Missing GOATCOUNTER_TOKEN or DASH_PASSPHRASE secret.")

class Http(Exception):
    def __init__(self, code, body): self.code, self.body = code, body

def call(method, path, body=None, raw=False, **q):
    url = f"{SITE}/api/v0/{path}" + (f"?{urllib.parse.urlencode(q)}" if q else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                time.sleep(0.3)  # GoatCounter allows 4 requests a second
                out = r.read()
                return (r.status, out) if raw else json.loads(out or b"{}")
        except urllib.error.HTTPError as e:
            text = e.read()[:300]
            if e.code == 429 and path.startswith("stats"):
                time.sleep(2 + attempt * 2); continue
            raise Http(e.code, text)
    raise Http(429, b"too many retries")

def stats(path, **q):
    try:
        return call("GET", path, **q)
    except Http as e:
        if e.code == 404:  # GoatCounter answers 404 when a period has no visits yet
            return {}
        if e.code in (401, 403):
            sys.exit(f"GoatCounter refused the API key ({e.code}): {e.body!r}")
        raise

# ---------- earlier data, so new opens can be added to it ----------
def unlock(box):
    k = hashlib.pbkdf2_hmac("sha256", PASS.encode(), base64.b64decode(box["salt"]), box["iter"], 32)
    return json.loads(AESGCM(k).decrypt(base64.b64decode(box["iv"]), base64.b64decode(box["data"]), None))
prev, old_digest = {}, None
try:
    with open(OUT) as f:
        box = json.load(f)
    old_digest = box.get("digest")
    prev = unlock(box)
except FileNotFoundError:
    pass
except Exception as e:  # passphrase changed or file damaged: start the rows again
    print("Could not read the earlier data, starting fresh:", type(e).__name__)

# ---------- GoatCounter totals ----------
now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0) + dt.timedelta(hours=1)
fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
data = {"ranges": {}}
for key, days in RANGES.items():
    q = {"start": fmt((now - dt.timedelta(days=days)).replace(hour=0)), "end": fmt(now)}
    total = stats("stats/total", **q)
    r = {"total": total.get("total", 0),
         "days": [{"day": s["day"], "n": s.get("daily", 0), "h": s.get("hourly", [])} for s in total.get("stats", [])]}
    for name in LISTS:
        r[name] = [{"name": s.get("name") or "(unknown)", "n": s.get("count", 0), "kind": s.get("ref_scheme")}
                   for s in stats(f"stats/{name}", limit=25, **q).get("stats", [])]
    data["ranges"][key] = r

# ---------- individual opens from the export ----------
rows = prev.get("rows", [])
last = prev.get("last_hit_id", 0)
resets = prev.get("resets", [])
export_note = None
new_rows, seen_before, downloaded_before = [], set(), set()
synced = prev.get("synced")
try:
    if SKIP_EXPORT:
        raise Http(0, b"skipped by hand")
    started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp = call("POST", "export", {"format": "csv", "start_from_hit_id": last})
    eid = exp["id"]
    for _ in range(60):
        info = call("GET", f"export/{eid}")
        if info.get("error"):
            raise Http(500, info["error"].encode())
        if info.get("finished_at"):
            break
        time.sleep(5)
    else:
        raise Http(504, b"export did not finish in time")
    status, body = call("GET", f"export/{eid}/download", raw=True)
    try:
        body = gzip.decompress(body)
    except OSError:
        pass
    reader = csv.reader(io.StringIO(body.decode("utf-8", "replace")))
    next(reader, None)  # header
    added = 0
    seen_before = {r[3] for r in rows}
    downloaded_before = {r[3] for r in rows if r[2] and r[1].lstrip("/") == "cv-download"}
    for c in reader:
        if len(c) < 14:
            continue
        path, event, browser, system, session, bot, ref, scheme, size, loc, first, when = \
            c[0], c[2], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13]
        if bot not in ("", "0"):
            continue
        if path.lstrip("/") in (RESET, UNDO):
            resets.append([when, "reset" if path.lstrip("/") == RESET else "undo"]); continue
        new_rows.append([when, path, 1 if event == "true" else 0, session, 1 if first == "true" else 0,
                     ref, scheme, browser, system, size, loc])
        rows.append([when, path, 1 if event == "true" else 0, session, 1 if first == "true" else 0,
                     ref, scheme, browser, system, size, loc])
        added += 1
    if info.get("last_hit_id"):
        last = info["last_hit_id"]
    synced = started  # every open before this moment is now in rows
    print(f"Added {added} opens from the export.")
except Http as e:
    if e.code == 0:
        export_note = prev.get("export_note"); print("Export skipped for this run.")
    elif e.code == 429:
        export_note = "export limit"; print("GoatCounter allows one export an hour; keeping the earlier opens.")
    elif e.code in (401, 403):
        export_note = "no export permission"; print("The API key can't export; individual opens are skipped.")
    else:
        export_note = f"export error {e.code}"; print(f"Export failed ({e.code}): {e.body!r}")

data.update({"rows": rows, "last_hit_id": last, "resets": resets[-20:], "export_note": export_note,
             "reset_tag": TAG, "live_key": LIVE, "site": SITE})

# ---------- phone alerts (ntfy) ----------
# The topic name comes from the passphrase, so only the dashboard can show it to you.
NTFY = os.environ.get("NTFY_URL", "https://ntfy.sh").rstrip("/")
TOPIC = "rami-resume-" + hashlib.sha256(("ntfy:" + PASS).encode()).hexdigest()[:16]
DASH = "https://ramiassaad009.github.io/RamiAssaad-Resume/analytics/"
LB = {"LB-AK": "Akkar", "LB-AS": "North Lebanon", "LB-BA": "Beirut", "LB-BH": "Baalbek-Hermel", "LB-BI": "Beqaa",
      "LB-JA": "South Lebanon", "LB-JL": "Mount Lebanon", "LB-NA": "Nabatieh"}
def where(loc):
    loc = (loc or "").upper()
    return LB.get(loc) or loc.split("-")[0] or "unknown place"
def alert(title, lines, tags):
    req = urllib.request.Request(f"{NTFY}/{TOPIC}", data="\n".join(lines).encode(), method="POST",
                                 headers={"Title": title, "Tags": tags, "Click": DASH, "Priority": "high"})
    try:
        urllib.request.urlopen(req, timeout=20).read(); print("Sent alert:", title)
    except Exception as e:
        print("Alert not sent:", type(e).__name__)
visit = {}  # session -> its first page open, for the source and place
for r in rows:
    if not r[2] and r[3] not in visit: visit[r[3]] = r
from zoneinfo import ZoneInfo
when_local = lambda w: dt.datetime.strptime(w, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).astimezone(ZoneInfo("Asia/Beirut")).strftime("%H:%M")
def label(sess):
    v = visit.get(sess)
    if not v: return "a visitor"
    src = v[5] if v[6] == "c" else ("LinkedIn" if "linkedin" in (v[5] or "") else "a direct visit" if not v[5] else v[5].split("/")[2] if "//" in v[5] else v[5])
    return f"{src}, {where(v[10])}"
downloads = sorted({r[3]: r for r in new_rows if r[2] and r[1].lstrip("/") == "cv-download" and r[3] not in downloaded_before}.values())
tagged = [r for r in new_rows if not r[2] and r[6] == "c" and r[3] not in seen_before]
tagged = list({r[3]: r for r in reversed(tagged)}.values())
if os.environ.get("TEST_ALERT") == "true":
    alert("Resume alerts are working", ["This test came from your hourly update on GitHub. Real alerts will look like this."], "white_check_mark")
if downloads:
    alert("Your CV was downloaded" if len(downloads) == 1 else f"Your CV was downloaded {len(downloads)} times",
          [f"{when_local(r[0])}  {label(r[3])}" for r in downloads[:8]], "page_facing_up")
if tagged:
    names = sorted({r[5] for r in tagged})
    alert(f"{', '.join(names[:3])} opened your resume" if len(names) <= 3 else f"{len(names)} tagged links opened your resume",
          [f"{when_local(r[0])}  {r[5]}, {where(r[10])}" for r in sorted(tagged)[:8]], "eyes")

# ---------- save, encrypted ----------
plain = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()  # "synced" alone is no reason to save
digest = hashlib.sha256(plain).hexdigest()
if digest == old_digest:
    print("No change in the statistics."); sys.exit(0)
payload = json.dumps({"updated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "synced": synced, **data},
                     separators=(",", ":")).encode()
salt, iv = os.urandom(16), os.urandom(12)
k = hashlib.pbkdf2_hmac("sha256", PASS.encode(), salt, ITER, 32)
ct = AESGCM(k).encrypt(iv, payload, None)
b = lambda x: base64.b64encode(x).decode()
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as f:
    json.dump({"v": 2, "iter": ITER, "salt": b(salt), "iv": b(iv), "data": b(ct), "digest": digest}, f)
print("Saved", OUT)
