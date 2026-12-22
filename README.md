# Reverse Proxy Web Application Firewall

A reverse-proxy WAF that layers signature rules, an ML classifier and automated
response, with structured telemetry and a live dashboard. Includes its own
deliberately vulnerable lab app, so no Docker or database install is needed.

## Architecture

```
Client -> [ AI-WAF :5000 ] -> Lab app (vulnapp.py :8081)
              |
   1. Ban check          (auto-response state)
   2. Honeypot paths     (/.env, /phpmyadmin, ... -> instant ban)
   3. Scanner user-agent (sqlmap, nikto, ...)
   4. Rate limiting      (global + stricter on login POSTs)
   5. Content inspection (signature rules + ML classifier, per input value)
   6. Forward + security headers + 404-flood watch
              |
        events.jsonl  ->  Dashboard :5001
```

Each detection is logged as JSON and tagged with an **OWASP Top 10** category and a
**MITRE ATT&CK** technique (see `META` in `rules.py`).

## Files

| File | Purpose |
|---|---|
| `vulnapp.py` | Deliberately vulnerable lab app (SQLi, XSS, path traversal), localhost only |
| `train.py` | Generates data (or merges `data.csv`), trains the TF-IDF + logistic regression model |
| `rules.py` | Regex signatures, OWASP/ATT&CK mapping, honeypot paths, scanner user-agents |
| `defense.py` | Strikes, auto-ban, rate limiting, 404-flood detection |
| `events.py` | Structured JSON logging |
| `waf.py` | The proxy and decision engine |
| `dashboard.py` | Live web dashboard |
| `test_waf.py` | End-to-end test of every layer |

## Setup (Windows, Linux or macOS)

```
pip install -r requirements.txt
python train.py
```
`train.py` creates `waf_model.joblib`. No dataset download is needed.

## Run (open three terminals in this folder)

```
Terminal 1:   python vulnapp.py      (lab app on http://127.0.0.1:8081)
Terminal 2:   python waf.py          (WAF on http://127.0.0.1:5000)
Terminal 3:   python dashboard.py    (dashboard on http://127.0.0.1:5001)
```

Open `http://127.0.0.1:8081` for the unprotected app and `http://127.0.0.1:5000`
for the same app behind the WAF.

### Setting environment variables on Windows

PowerShell:
```powershell
$env:TRUST_XFF="1"; python waf.py
```
Command Prompt:
```cmd
set TRUST_XFF=1
python waf.py
```
Variables stay set for that terminal window until you close it or clear them
(PowerShell: `Remove-Item Env:TRUST_XFF`, cmd: `set TRUST_XFF=`).

## Manual demo: unprotected vs protected

Try these in a browser (or with curl) on both ports. Port 8081 is vulnerable; port 5000 should return `403`.

| Attack | URL (replace the port) |
|---|---|
| SQL injection | `/search?q=' OR 1=1--` (lists every product) |
| Auth bypass | `/login`, username `admin'--`, any password |
| Reflected XSS | `/greet?name=<script>alert(1)</script>` |
| Path traversal | `/view?file=../vulnapp.py` (shows the app's source) |

## Automated tests

```
set TRUST_XFF=1
python waf.py
python test_waf.py
```
(Use the PowerShell form above if you use PowerShell.) `TRUST_XFF` lets each test
section use its own fake client IP so one ban doesn't affect the others.
Never enable it in a real deployment: clients could spoof their IP.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:8081` | Protected app |
| `MODE` | `block` | `detect` = log only, never block |
| `DETECTORS` | `rules,ml` | Use `rules` or `ml` alone to compare layers |
| `THRESHOLD` | `0.5` | ML attack probability needed to block |
| `RATE_LIMIT` / `LOGIN_LIMIT` | `120` / `10` | Requests per minute per IP / login POSTs per minute |
| `BAN_STRIKES` / `BAN_SECONDS` | `5` / `120` | Blocks in 60s before a ban / ban length |
| `BLOCK_SCANNER_UA` | `1` | Block sqlmap/nikto/... user-agents |
| `SECURITY_HEADERS` | `1` | Add hardening headers |

