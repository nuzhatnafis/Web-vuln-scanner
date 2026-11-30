"""
Vulnerability check modules for the Web Vulnerability Scanner.
Only run these against sites you own or are explicitly authorized to test.
"""
from urllib.parse import urljoin

import requests

HEADERS = {"User-Agent": "Mozilla/5.0 (Security Scanner - Authorized Testing Only)"}
TIMEOUT = 10

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "'\"><script>alert('XSS')</script>",
    "<svg onload=alert('XSS')>",
]
SQLI_PAYLOADS = ["'", "' OR '1'='1", "' OR '1'='1' --", "' UNION SELECT NULL--"]
SQLI_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql",
    "unclosed quotation mark", "quoted string not properly terminated",
    "postgresql error", "ora-01756", "sqlite3.operationalerror",
]
SECURITY_HEADERS = {
    "X-Frame-Options": "Clickjacking protection missing",
    "X-Content-Type-Options": "MIME sniffing protection missing",
    "Content-Security-Policy": "CSP header missing",
    "Strict-Transport-Security": "HSTS not configured",
    "Referrer-Policy": "Referrer policy not set",
    "Permissions-Policy": "Permissions policy not set",
}


def check_security_headers(url):
    findings = []
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, verify=False)
    except requests.RequestException as e:
        return [{"type": "Connection Error", "severity": "Info",
                 "detail": str(e)[:150], "url": url}]
    for header, desc in SECURITY_HEADERS.items():
        if header not in r.headers:
            findings.append({"type": "Missing Security Header", "severity": "Medium",
                             "detail": f"{header}: {desc}", "url": url})
    if r.headers.get("Server"):
        findings.append({"type": "Information Disclosure", "severity": "Low",
                         "detail": f"Server header reveals: {r.headers['Server']}", "url": url})
    return findings


def _submit(form, page_url, payload):
    """Fill every text-like input with payload and submit the form."""
    target = urljoin(page_url, form.get("action") or page_url)
    method = (form.get("method") or "get").lower()
    data = {}
    for tag in form.find_all(["input", "textarea"]):
        name = tag.get("name")
        if not name:
            continue
        itype = (tag.get("type") or "text").lower()
        data[name] = payload if itype not in ("submit", "hidden", "button") else tag.get("value", "")
    try:
        if method == "post":
            return target, requests.post(target, data=data, headers=HEADERS,
                                         timeout=TIMEOUT, verify=False)
        return target, requests.get(target, params=data, headers=HEADERS,
                                    timeout=TIMEOUT, verify=False)
    except requests.RequestException:
        return target, None


def check_xss(url, forms):
    findings = []
    for form in forms:
        for payload in XSS_PAYLOADS:
            target, resp = _submit(form, url, payload)
            if resp is not None and payload in resp.text:
                findings.append({"type": "Reflected XSS", "severity": "High",
                                 "detail": f"Payload reflected unescaped: {payload}",
                                 "url": target})
                break
    return findings


def check_sqli(url, forms):
    findings = []
    for form in forms:
        for payload in SQLI_PAYLOADS:
            target, resp = _submit(form, url, payload)
            if resp is None:
                continue
            body = resp.text.lower()
            if any(err in body for err in SQLI_ERRORS):
                findings.append({"type": "SQL Injection", "severity": "Critical",
                                 "detail": f"SQL error triggered by: {payload}",
                                 "url": target})
                break
    return findings


def check_open_redirect(url):
    findings = []
    for param in ["redirect", "url", "next", "return", "goto", "target"]:
        for payload in ["https://evil.example", "//evil.example"]:
            test_url = f"{url}?{param}={payload}"
            try:
                r = requests.get(test_url, headers=HEADERS, timeout=TIMEOUT,
                                 allow_redirects=False, verify=False)
            except requests.RequestException:
                continue
            if "evil.example" in r.headers.get("Location", ""):
                findings.append({"type": "Open Redirect", "severity": "Medium",
                                 "detail": f"Redirects offsite via parameter '{param}'",
                                 "url": test_url})
                break
    return findings
