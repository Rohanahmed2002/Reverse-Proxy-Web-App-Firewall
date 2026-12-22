"""
Signature (rule-based) detection layer + threat metadata.

Every detection is tagged with an OWASP Top 10 category and a MITRE ATT&CK
technique so alerts can be mapped back to your threat model.
"""
import re
from collections import namedtuple

# category -> (OWASP category, MITRE ATT&CK technique)
META = {
    "SQL Injection":            ("A03:2021 Injection", "T1190 Exploit Public-Facing Application"),
    "Cross-Site Scripting":     ("A03:2021 Injection", "T1190 Exploit Public-Facing Application"),
    "Path Traversal":           ("A01:2021 Broken Access Control", "T1190 Exploit Public-Facing Application"),
    "Command Injection":        ("A03:2021 Injection", "T1059 Command and Scripting Interpreter"),
    "Anomalous Payload (ML)":   ("A03:2021 Injection", "T1190 Exploit Public-Facing Application"),
    "Scanner / Recon":          ("A05:2021 Security Misconfiguration", "T1595 Active Scanning"),
    "Honeypot Access":          ("A05:2021 Security Misconfiguration", "T1595.002 Vulnerability Scanning"),
    "Brute Force":              ("A07:2021 Identification and Authentication Failures", "T1110 Brute Force"),
    "Rate Limit Exceeded":      ("API4:2023 Unrestricted Resource Consumption", "T1499 Endpoint Denial of Service"),
    "Banned IP":                ("n/a", "n/a"),
}

Signature = namedtuple("Signature", "name category regex")


def _s(name, category, pattern):
    return Signature(name, category, re.compile(pattern, re.I | re.S))


SIGNATURES = [
    # ---- SQL injection
    _s("SQLi: UNION SELECT", "SQL Injection", r"\bunion\b[\s/*+]*(all\b[\s/*+]*)?select\b"),
    _s("SQLi: boolean tautology", "SQL Injection", r"['\")]\s*(or|and)\s+['\"(]?\w*['\")]?\s*(=|<|>|like\b)"),
    _s("SQLi: numeric tautology", "SQL Injection", r"\b(or|and)\s+\d+\s*=\s*\d+"),
    _s("SQLi: quote + comment", "SQL Injection", r"['\"]\s*(--|#|/\*)"),
    _s("SQLi: time-based", "SQL Injection", r"\b(sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay)"),
    _s("SQLi: stacked query", "SQL Injection", r";\s*(drop|delete|insert|update|truncate|alter|exec)\b"),
    _s("SQLi: DB fingerprinting", "SQL Injection",
       r"information_schema|@@version|xp_cmdshell|load_file\s*\(|into\s+(out|dump)file"),
    # ---- Cross-site scripting
    _s("XSS: script tag", "Cross-Site Scripting", r"<\s*/?\s*script\b"),
    _s("XSS: event handler", "Cross-Site Scripting",
       r"\bon(error|load|focus|click|mouse\w+|toggle|begin|start|submit|change)\s*="),
    _s("XSS: javascript: URI", "Cross-Site Scripting", r"javascript\s*:"),
    _s("XSS: dangerous tag", "Cross-Site Scripting", r"<\s*(iframe|object|embed|svg|meta)\b"),
    _s("XSS: DOM access", "Cross-Site Scripting", r"document\s*\.\s*(cookie|location|write)|window\s*\.\s*location"),
    # ---- Path traversal / file inclusion
    _s("Traversal: ../ sequence", "Path Traversal", r"\.\.[/\\]"),
    _s("Traversal: sensitive file", "Path Traversal",
       r"/etc/(passwd|shadow|group|hosts)\b|\bboot\.ini\b|win\.ini|[a-z]:[/\\]windows"),
    _s("Traversal: null byte / file://", "Path Traversal", r"\x00|\bfile://"),
    # ---- Command injection
    _s("CmdI: shell operator + command", "Command Injection",
       r"(;|\|\|?|&&|`)\s*(ls|cat|id|whoami|uname|wget|curl|nc|ncat|netcat|ping|bash|sh|powershell|cmd|rm|chmod)\b"),
    _s("CmdI: command substitution", "Command Injection", r"\$\([^)]*\)|`[^`]+`"),
    _s("CmdI: shell path / netcat", "Command Injection", r"/bin/(ba|z)?sh\b|\bnc\s+-[el]"),
]


# Check injection types before path traversal so "; cat /etc/passwd" is labelled Command Injection
_ORDER = ["SQL Injection", "Cross-Site Scripting", "Command Injection", "Path Traversal"]
SIGNATURES.sort(key=lambda sig: _ORDER.index(sig.category))


def match(normalized_value: str):
    """Return the first matching Signature for an already-normalized value, else None."""
    for sig in SIGNATURES:
        if sig.regex.search(normalized_value):
            return sig
    return None


# ---- Known attack-tool user agents
SCANNER_UA = re.compile(
    r"sqlmap|nikto|nmap|nessus|acunetix|wpscan|dirbuster|gobuster|ffuf|masscan|nuclei|zgrab|havij|w3af|openvas",
    re.I)

# ---- Honeypot paths: no legitimate user ever requests these
HONEYPOTS = {
    "/.env", "/.git/config", "/admin-backup", "/phpmyadmin", "/wp-login.php",
    "/backup.sql", "/db.sql", "/server-status", "/config.php.bak", "/.aws/credentials",
}
