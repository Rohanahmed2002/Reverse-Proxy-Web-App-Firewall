"""
AI-WAF: reverse proxy with layered defenses.

Request pipeline:
  1. Banned IP?            -> 403
  2. Honeypot path?        -> 404 + immediate ban
  3. Scanner user-agent?   -> 403
  4. Rate limit exceeded?  -> 429
  5. Signature rules + ML  -> 403 (and strike; enough strikes -> auto-ban)
  6. Forward to upstream, add security headers, watch for 404 floods

Run:  python waf.py   (protects the lab app on :8081)
Config (environment variables):
  TARGET            protected app URL                       http://127.0.0.1:8081
  PORT              WAF listen port                         5000
  MODE              block | detect (log only)               block
  DETECTORS         rules,ml  (use one to compare layers)   rules,ml
  THRESHOLD         ML attack probability to block          0.5
  RATE_LIMIT        requests/min/IP                         120
  LOGIN_LIMIT       login POSTs/min/IP                      10
  BAN_STRIKES       blocked requests (60s) before ban       5
  BAN_SECONDS       ban duration                            120
  BLOCK_SCANNER_UA  block sqlmap/nikto/... user agents      1
  SECURITY_HEADERS  add hardening headers to responses      1
  TRUST_XFF         trust X-Forwarded-For (lab testing only!) 0
"""
import os
from urllib.parse import quote

import joblib
import requests
from flask import Flask, Response, request

import rules
from common import normalize
from defense import Defense
from events import log_event

TARGET = os.environ.get("TARGET", "http://127.0.0.1:8081").rstrip("/")
PORT = int(os.environ.get("PORT", "5000"))
MODE = os.environ.get("MODE", "block")
THRESHOLD = float(os.environ.get("THRESHOLD", "0.5"))
DETECTORS = {d.strip() for d in os.environ.get("DETECTORS", "rules,ml").split(",")}
USE_RULES, USE_ML = "rules" in DETECTORS, "ml" in DETECTORS
BAN_SECONDS = int(os.environ.get("BAN_SECONDS", "120"))
BLOCK_SCANNER_UA = os.environ.get("BLOCK_SCANNER_UA", "1") == "1"
SECURITY_HEADERS = os.environ.get("SECURITY_HEADERS", "1") == "1"
TRUST_XFF = os.environ.get("TRUST_XFF", "0") == "1"

defense = Defense(rate_limit=int(os.environ.get("RATE_LIMIT", "120")),
                  login_limit=int(os.environ.get("LOGIN_LIMIT", "10")),
                  ban_strikes=int(os.environ.get("BAN_STRIKES", "5")),
                  ban_seconds=BAN_SECONDS)
model = joblib.load("waf_model.joblib") if USE_ML else None
app = Flask(__name__)

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
              "te", "trailers", "transfer-encoding", "upgrade",
              "content-length", "content-encoding", "host"}
METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"]
SEC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
}


@app.after_request
def add_security_headers(resp):
    if SECURITY_HEADERS:
        for k, v in SEC_HEADERS.items():
            resp.headers.setdefault(k, v)  # never override the app's own policy
    return resp


# ------------------------------------------------------------------ helpers
def client_ip():
    if TRUST_XFF and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


def flatten(obj):
    if isinstance(obj, dict):
        return [v for x in obj.values() for v in flatten(x)]
    if isinstance(obj, list):
        return [v for x in obj for v in flatten(x)]
    return [str(obj)]


def extract_values(body: bytes):
    """Every user-controlled value: path, query params, form fields, JSON values or raw body."""
    vals = [request.path]
    vals += [v for _, v in request.args.items(multi=True)]
    if request.form:
        vals += [v for _, v in request.form.items(multi=True)]
    else:
        js = request.get_json(silent=True)
        if js is not None:
            vals += flatten(js)
        elif body:
            vals.append(body.decode("utf-8", errors="ignore")[:5000])
    return [v for v in vals if v]


def analyze(values):
    """Return (finding or None, highest ML score). Rules and ML are both optional layers."""
    if not values:
        return None, 0.0
    norm = [normalize(v) for v in values]
    probs = model.predict_proba(norm)[:, 1] if USE_ML else [0.0] * len(norm)
    best, best_rank = None, None
    for raw, n, p in zip(values, norm, probs):
        sig = rules.match(n) if USE_RULES else None
        ml_hit = USE_ML and p >= THRESHOLD
        if not sig and not ml_hit:
            continue
        finding = {
            "category": sig.category if sig else "Anomalous Payload (ML)",
            "detector": "rule+ml" if (sig and ml_hit) else ("rule" if sig else "ml"),
            "rule": sig.name if sig else None,
            "ml_score": round(float(p), 3),
            "value": raw[:200],
        }
        rank = (1 if sig else 0, float(p))
        if best_rank is None or rank > best_rank:
            best, best_rank = finding, rank
    return best, float(max(probs))


def deny(status, message, category, retry_after=None):
    resp = Response(f"{status} {message}\n", status=status, mimetype="text/plain")
    resp.headers["X-WAF-Block"] = category
    if retry_after:
        resp.headers["Retry-After"] = str(int(retry_after))
    return resp


def do_ban(base, category, detector):
    defense.ban(base["ip"], category)
    owasp, attack = rules.META[category]
    log_event(**base, action="BAN", category=category, detector=detector,
              owasp=owasp, attack_id=attack, duration=BAN_SECONDS)


def threat(base, category, detector, status=403, message="Request blocked by AI-WAF",
           strike=True, **extra):
    """Log a detection. In block mode return a deny response, in detect mode return None."""
    owasp, attack = rules.META[category]
    action = "BLOCK" if MODE == "block" else "DETECT"
    log_event(**base, action=action, category=category, detector=detector,
              owasp=owasp, attack_id=attack, **extra)
    if MODE != "block":
        return None
    if strike and defense.strike(base["ip"]):
        do_ban(base, category, "auto-response")
    return deny(status, message, category)


# ------------------------------------------------------------------ proxy
@app.route("/", defaults={"path": ""}, methods=METHODS)
@app.route("/<path:path>", methods=METHODS)
def proxy(path):
    body = request.get_data()  # read first, so form parsing doesn't swallow the body
    ip = client_ip()
    base = {"ip": ip, "method": request.method, "path": request.path,
            "user_agent": request.headers.get("User-Agent", "")[:120]}

    # 1. banned?
    if MODE == "block":
        left = defense.is_banned(ip)
        if left:
            log_event(**base, action="BANNED", category="Banned IP", detector="auto-response")
            return deny(403, f"Your IP is temporarily banned ({left}s left)", "Banned IP", left)

    # 2. honeypot
    if request.path.lower().rstrip("/") in rules.HONEYPOTS:
        resp = threat(base, "Honeypot Access", "honeypot", status=404,
                      message="Not Found", strike=False)
        if resp is not None:
            do_ban(base, "Honeypot Access", "honeypot")
            return resp

    # 3. known scanner user-agent
    if BLOCK_SCANNER_UA:
        m = rules.SCANNER_UA.search(base["user_agent"])
        if m:
            resp = threat(base, "Scanner / Recon", "user-agent", rule=f"UA contains '{m.group(0)}'")
            if resp is not None:
                return resp

    # 4. rate limiting
    violation = defense.rate_check(ip, request.method, request.path)
    if violation:
        category = "Brute Force" if violation == "login" else "Rate Limit Exceeded"
        resp = threat(base, category, "rate-limit", status=429,
                      message="Too many requests", strike=False)
        if resp is not None:
            resp.headers["Retry-After"] = "60"
            return resp

    # 5. content inspection: signature rules + ML
    finding, max_score = analyze(extract_values(body))
    if finding:
        resp = threat(base, **finding)
        if resp is not None:
            return resp
    else:
        log_event(**base, action="ALLOW", ml_score=round(max_score, 3))

    # 6. forward to the protected app
    url = TARGET + quote(request.path)
    if request.query_string:
        url += "?" + request.query_string.decode(errors="ignore")
    headers = {k: v for k, v in request.headers if k.lower() not in HOP_BY_HOP}
    try:
        r = requests.request(request.method, url, headers=headers, data=body,
                             allow_redirects=False, timeout=30)
    except requests.RequestException as e:
        print(f"[ERROR] upstream unreachable: {e}", flush=True)
        return Response(f"502 Bad Gateway - cannot reach {TARGET}\n", status=502, mimetype="text/plain")

    if r.status_code == 404 and MODE == "block" and defense.not_found(ip):
        do_ban(base, "Scanner / Recon", "404-flood")

    out = Response(r.content, status=r.status_code)
    for k, v in r.headers.items():
        if k.lower() in HOP_BY_HOP or k.lower() == "set-cookie":
            continue
        if k.lower() == "location":
            v = v.replace(TARGET, "")  # keep redirects going through the WAF
        out.headers[k] = v
    for c in r.raw.headers.getlist("Set-Cookie"):
        out.headers.add("Set-Cookie", c)
    return out


if __name__ == "__main__":
    print(f"AI-WAF :{PORT} -> {TARGET} | mode={MODE} detectors={sorted(DETECTORS)} "
          f"threshold={THRESHOLD} | trust_xff={TRUST_XFF}")
    app.run(host="0.0.0.0", port=PORT, threaded=True)
