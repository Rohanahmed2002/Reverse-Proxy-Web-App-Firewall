"""
Exercise every defense layer through the WAF and print PASS/FAIL.

Start the WAF with  TRUST_XFF=1  so each test section can use its own fake
client IP (otherwise one ban would affect all later sections):

    TRUST_XFF=1 python waf.py
    python test_waf.py

Use only against your own lab setup.
"""
import sys

import requests

WAF = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5000"
SEARCH_PATH = "/search"
results = []


def req(ip, method="GET", path=SEARCH_PATH, params=None, data=None, ua=None):
    headers = {"X-Forwarded-For": ip}
    if ua:
        headers["User-Agent"] = ua
    return requests.request(method, WAF + path, params=params, data=data, headers=headers,
                            allow_redirects=False, timeout=20)


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name:<34} {detail}")


def section(title):
    print(f"\n=== {title} ===")


# name: (path, parameter, payload)
ATTACKS = {
    "SQLi tautology": ("/search", "q", "' OR 1=1--"),
    "SQLi UNION": ("/item", "id", "1 UNION SELECT username,password,3 FROM users"),
    "SQLi time-based": ("/search", "q", "1' AND SLEEP(5)--"),
    "XSS script tag": ("/greet", "name", "<script>alert(1)</script>"),
    "XSS img onerror": ("/greet", "name", "<img src=x onerror=alert(document.cookie)>"),
    "Path traversal": ("/view", "file", "../../../../etc/passwd"),
    "Command injection": ("/search", "q", "127.0.0.1; cat /etc/passwd"),
}
BENIGN = ["5", "john smith", "o'brien", "cheap flights to dubai", "ali.khan@gmail.com"]

section("1. Benign traffic (must NOT be blocked)")
for v in BENIGN:
    r = req("198.51.100.1", params={"q": v})
    check(f"benign: {v}", r.status_code not in (403, 429), f"HTTP {r.status_code}")

section("2. Attacks (must be blocked)")
for i, (name, (path, param, payload)) in enumerate(ATTACKS.items()):
    r = req(f"198.51.100.{20 + i}", path=path, params={param: payload})  # one IP per attack
    check(name, r.status_code == 403, f"HTTP {r.status_code}  [{r.headers.get('X-WAF-Block', '-')}]")

section("3. Auto-ban after repeated attacks")
for _ in range(6):  # BAN_STRIKES defaults to 5
    req("198.51.100.2", params={"q": "' OR 1=1--"})
r = req("198.51.100.2", params={"q": "laptop"})
check("benign request from banned IP", r.status_code == 403 and r.headers.get("X-WAF-Block") == "Banned IP",
      f"HTTP {r.status_code}  [{r.headers.get('X-WAF-Block', '-')}]")

section("4. Honeypot")
r = req("198.51.100.3", path="/.env")
check("honeypot /.env", r.status_code == 404 and r.headers.get("X-WAF-Block") == "Honeypot Access", f"HTTP {r.status_code}")
r = req("198.51.100.3", params={"q": "laptop"})
check("IP banned after honeypot hit", r.status_code == 403, f"HTTP {r.status_code}")

section("5. Scanner user-agent")
r = req("198.51.100.4", params={"q": "laptop"}, ua="sqlmap/1.7.2#stable (https://sqlmap.org)")
check("sqlmap user-agent", r.status_code == 403, f"HTTP {r.status_code}  [{r.headers.get('X-WAF-Block', '-')}]")

section("6. Login brute-force protection")
codes = [req("198.51.100.5", "POST", "/login",
             data={"username": "admin", "password": f"guess{i}", "Login": "Login"}).status_code
         for i in range(15)]
check("login POSTs rate-limited", 429 in codes, f"status codes: {codes}")

section("7. 404 flood (directory scanner)")
for i in range(20):
    req("198.51.100.7", path=f"/no-such-page-{i}.php")
r = req("198.51.100.7", params={"q": "laptop"})
check("IP banned after 404 flood", r.status_code == 403, f"HTTP {r.status_code}")

section("8. Security headers")
r = req("198.51.100.6", params={"q": "laptop"})
for h in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"):
    check(f"header {h}", h in r.headers)

print(f"\nResult: {sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
