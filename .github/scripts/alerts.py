"""Phone alerts for the resume site, checked every few minutes by GitHub Actions.

Looks at GoatCounter's live counts for this hour and the last one, compares them with the
previous check (kept in .alert-state/state.json between runs), and sends an ntfy alert for
new visitors and CV downloads. Needs the GOATCOUNTER_TOKEN (or GOATCOUNTER_LIVE_TOKEN) and
DASH_PASSPHRASE secrets; the alert topic is made from the passphrase, as on the dashboard.
"""
import datetime as dt, hashlib, json, os, sys, time, urllib.error, urllib.parse, urllib.request

SITE = os.environ.get("GOATCOUNTER_SITE", "https://ramiassaad.goatcounter.com").rstrip("/")
TOKEN = os.environ.get("GOATCOUNTER_LIVE_TOKEN") or os.environ.get("GOATCOUNTER_TOKEN", "")
PASS = os.environ.get("DASH_PASSPHRASE", "")
NTFY = os.environ.get("NTFY_URL", "https://ntfy.sh").rstrip("/")
STATE = os.environ.get("STATE_FILE", ".alert-state/state.json")
DASH = "https://ramiassaad009.github.io/RamiAssaad-Resume/analytics/"
if not TOKEN or not PASS:
    sys.exit("Missing GOATCOUNTER_TOKEN or DASH_PASSPHRASE secret.")
TOPIC = "rami-resume-" + hashlib.sha256(("ntfy:" + PASS).encode()).hexdigest()[:16]

def get(path, **q):
    url = f"{SITE}/api/v0/{path}?{urllib.parse.urlencode(q)}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                time.sleep(0.3)
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {}
            if e.code == 429:
                time.sleep(2 + 2 * attempt); continue
            sys.exit(f"GoatCounter answered {e.code} for {path}")
    sys.exit("GoatCounter kept saying 'too many requests'")

def alert(title, lines, tags):
    req = urllib.request.Request(f"{NTFY}/{TOPIC}", data="\n".join(lines).encode(), method="POST",
                                 headers={"Title": title, "Tags": tags, "Click": DASH, "Priority": "high"})
    try:
        urllib.request.urlopen(req, timeout=20).read(); print("Sent alert:", title)
    except Exception as e:
        print("Alert not sent:", type(e).__name__)

def name_of(ref):
    ref = (ref or "").strip()
    host = ref.split("//", 1)[-1].split("/", 1)[0].removeprefix("www.").lower()
    if "linkedin" in host or host == "lnkd.in": return "LinkedIn"
    if host.startswith("mail.google"): return "Gmail"
    if "google." in host: return "Google"
    return ref if "//" not in ref else host

fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
hour = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
counts = {}
for h in (hour - dt.timedelta(hours=1), hour):
    q = {"start": fmt(h), "end": fmt(h)}
    hits = get("stats/hits", limit=100, **q).get("hits", [])
    page = lambda x: not x.get("event") and x.get("path", "").lower().strip("/").startswith("ramiassaad-resume")
    refs = {}
    for r in get("stats/toprefs", limit=50, **q).get("stats", []):
        if r.get("name"):
            refs[name_of(r["name"])] = refs.get(name_of(r["name"]), 0) + r.get("count", 0)
    counts[fmt(h)] = {"v": sum(x.get("count", 0) for x in hits if page(x)),
                      "cv": sum(x.get("count", 0) for x in hits if x.get("event") and x.get("path", "").strip("/") == "cv-download"),
                      "refs": refs}

try:
    with open(STATE) as f:
        before = json.load(f)
except (FileNotFoundError, ValueError):
    before = None

if before is None:
    print("First check: remembering the current counts, no alerts.")
else:
    new_v = new_cv = 0
    sources = {}
    for h, c in counts.items():
        p = before.get(h, {"v": 0, "cv": 0, "refs": {}})
        new_v += max(0, c["v"] - p["v"])
        new_cv += max(0, c["cv"] - p["cv"])
        for n, k in c["refs"].items():
            d = k - p["refs"].get(n, 0)
            if d > 0: sources[n] = sources.get(n, 0) + d
    if new_v:
        lines = [f"From {n}" + (f" ({k})" if k > 1 else "") for n, k in sorted(sources.items(), key=lambda x: -x[1])]
        rest = new_v - sum(sources.values())
        if rest > 0: lines.append("Typed or bookmarked" + (f" ({rest})" if rest > 1 else ""))
        alert("Someone opened your resume" if new_v == 1 else f"{new_v} people opened your resume", lines or ["Open your dashboard for details."], "eyes")
    if new_cv:
        alert("Your CV was downloaded" if new_cv == 1 else f"Your CV was downloaded {new_cv} times", ["Open your dashboard for details."], "page_facing_up")
    if not new_v and not new_cv:
        print("Nothing new.")

os.makedirs(os.path.dirname(STATE), exist_ok=True)
with open(STATE, "w") as f:
    json.dump(counts, f)
