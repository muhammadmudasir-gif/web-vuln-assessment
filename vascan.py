#!/usr/bin/env python3
"""Web App Vulnerability Assessment (passive, non-intrusive).

Checks a web app's *responses* for the misconfigurations that show up in almost
every OWASP Top 10 report: missing security headers, unsafe cookies, banner
disclosure, mixed content, insecure forms and verbose errors.

It is deliberately passive: it requests the page once (like a browser would) and
reads what comes back. It does not fuzz, brute force or attack anything.

Usage:
    python vascan.py https://example.com
    python vascan.py https://example.com --json
    python vascan.py --from-file response.txt        # analyse a saved raw response

Only assess applications you own or have written permission to test.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 10
MAX_BODY = 2 * 1024 * 1024  # never read more than 2 MB

# OWASP Top 10 (2021)
OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A09": "A09:2021 Security Logging and Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding(sev, owasp, title, evidence, fix):
    return {"severity": sev, "owasp": owasp, "title": title, "evidence": evidence, "fix": fix}


def parse_headers(raw):
    """Case-insensitive dict of the last occurrence of each header (like a browser)."""
    headers = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if not name or " " in name:
            continue
        value = value.strip()
        if name == "set-cookie" and name in headers:
            # a response can carry several Set-Cookie headers; never drop one
            headers[name] = headers[name] + "\n" + value
        else:
            headers[name] = value
    return headers


def check_headers(headers, url=""):
    out = []
    h = headers

    if url.startswith("http://"):
        out.append(finding("high", "A02", "Site is served over plain HTTP",
                           "URL scheme is http://", "Serve over HTTPS and redirect http:// to https:// with HSTS."))

    hsts = h.get("strict-transport-security", "")
    if not hsts:
        out.append(finding("high", "A05", "Missing HSTS header",
                           "No Strict-Transport-Security", "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            out.append(finding("medium", "A05", "HSTS max-age is short",
                               f"max-age={age}", "Use max-age of at least 15552000 (180 days), ideally 31536000."))

    csp = h.get("content-security-policy", "")
    if not csp:
        out.append(finding("high", "A05", "Missing Content-Security-Policy",
                           "No Content-Security-Policy", "Start with: default-src 'self'; then allowlist only what you need."))
    else:
        low = csp.lower()
        if "unsafe-inline" in low and "script-src" in low:
            out.append(finding("medium", "A03", "CSP allows inline scripts",
                               "script-src contains 'unsafe-inline'", "Move inline scripts to files or use nonces/hashes."))
        if re.search(r"(script-src|default-src)[^;]*\*", low):
            out.append(finding("medium", "A05", "CSP allows any origin",
                               "wildcard in script-src/default-src", "Name the specific origins you load scripts from."))
        if "unsafe-eval" in low:
            out.append(finding("low", "A03", "CSP allows eval()",
                               "'unsafe-eval' present", "Remove 'unsafe-eval'; it re-enables code-injection paths."))

    xfo = h.get("x-frame-options", "").lower()
    fa = "frame-ancestors" in h.get("content-security-policy", "").lower()
    if not xfo and not fa:
        out.append(finding("medium", "A05", "Clickjacking protection missing",
                           "No X-Frame-Options and no CSP frame-ancestors", "Add X-Frame-Options: DENY, or CSP frame-ancestors 'none'."))
    elif xfo and xfo not in ("deny", "sameorigin"):
        out.append(finding("low", "A05", "Weak X-Frame-Options value",
                           f"X-Frame-Options: {xfo}", "Use DENY or SAMEORIGIN."))

    if not h.get("x-content-type-options", "").lower().startswith("nosniff"):
        out.append(finding("medium", "A05", "Missing X-Content-Type-Options: nosniff",
                           "Header absent or not nosniff", "Add X-Content-Type-Options: nosniff to stop MIME sniffing."))

    if not h.get("referrer-policy"):
        out.append(finding("low", "A05", "Missing Referrer-Policy",
                           "No Referrer-Policy", "Add: Referrer-Policy: strict-origin-when-cross-origin"))

    if not h.get("permissions-policy") and not h.get("feature-policy"):
        out.append(finding("info", "A05", "No Permissions-Policy",
                           "Header absent", "Disable features you do not use, e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()"))

    server = h.get("server", "")
    if server:
        if re.search(r"\d+\.\d+", server):
            out.append(finding("medium", "A06", "Server version disclosed",
                               f"Server: {server}", "Return a generic Server header; exact versions help attackers match CVEs."))
        else:
            out.append(finding("info", "A06", "Server header present", f"Server: {server}", "Consider removing the banner entirely."))
    for powered in ("x-powered-by", "x-aspnet-version", "x-generator"):
        if powered in h:
            out.append(finding("low", "A06", "Technology disclosure",
                               f"{powered}: {h[powered]}", f"Remove the {powered} header."))
    return out


def check_cookies(headers, url=""):
    out = []
    raw = headers.get("set-cookie")
    if not raw:
        return out
    cookies = [c.strip() for c in re.split(r"[\n]", raw) if "=" in c]
    if len(cookies) == 1:  # single header line carrying several cookies
        cookies = [c for c in re.split(r",(?=[^;=]+?=)", cookies[0]) if "=" in c]
    for c in cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        if "secure" not in low and url.startswith("https://"):
            out.append(finding("high", "A02", f"Cookie '{name}' is missing Secure",
                               c.strip()[:160], f"Set the Secure flag on '{name}' so it is never sent over HTTP."))
        if "httponly" not in low:
            out.append(finding("medium", "A07", f"Cookie '{name}' is missing HttpOnly",
                               c.strip()[:160], f"Set HttpOnly on '{name}' unless JavaScript genuinely needs it (session cookies never do)."))
        if "samesite" not in low:
            out.append(finding("medium", "A01", f"Cookie '{name}' has no SameSite",
                               c.strip()[:160], f"Set SameSite=Lax (or Strict) on '{name}' to blunt cross-site request forgery."))
        elif "samesite=none" in low and "secure" not in low:
            out.append(finding("high", "A01", f"Cookie '{name}' is SameSite=None without Secure",
                               c.strip()[:160], "SameSite=None requires Secure; browsers reject it otherwise."))
    return out


FORM_RE = re.compile(r"<form\b[^>]*>", re.I | re.S)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.I | re.S)
ATTR_RE = re.compile(r'(\w[\w-]*)\s*=\s*"([^"]*)"|(\w[\w-]*)\s*=\s*\'([^\']*)\'', re.I)


def attrs(tag):
    d = {}
    for m in ATTR_RE.finditer(tag):
        if m.group(1):
            d[m.group(1).lower()] = m.group(2)
        else:
            d[m.group(3).lower()] = m.group(4)
    return d


def check_body(body, url=""):
    out = []
    if not body:
        return out
    low = body.lower()

    # password form submitted with GET leaks credentials into URLs, logs and history
    for m in FORM_RE.finditer(body):
        a = attrs(m.group(0))
        chunk = body[m.end():m.end() + 4000].lower()
        if "type=\"password\"" in chunk or "type='password'" in chunk:
            if a.get("method", "get").lower() == "get":
                out.append(finding("high", "A07", "Password form uses GET",
                                   f"<form action=\"{a.get('action', '')}\" method=\"get\">",
                                   "Use method=\"post\" so credentials never appear in the URL or server logs."))
            break

    for m in INPUT_RE.finditer(body):
        a = attrs(m.group(0))
        if a.get("type", "").lower() == "password" and a.get("autocomplete", "").lower() == "on":
            out.append(finding("low", "A07", "Password field allows autocomplete",
                               m.group(0)[:120], "Use autocomplete=\"current-password\" or \"new-password\"."))
            break

    if url.startswith("https://"):
        mixed = re.findall(r'(?:src|href)\s*=\s*["\']http://[^"\']+', low)
        if mixed:
            out.append(finding("high", "A02", "Mixed content: HTTP resources on an HTTPS page",
                               ", ".join(mixed[:3])[:160], "Load every asset over https:// or the padlock is a lie."))

    if re.search(r"<title>\s*(index of|directory listing)", low) or "parent directory" in low and "index of" in low:
        out.append(finding("high", "A01", "Directory listing appears enabled",
                           "<title>Index of ...", "Turn off directory listing in the server config."))

    if re.search(r"stack trace|traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|notice: undefined", low):
        out.append(finding("medium", "A05", "Verbose error output on the page",
                           "stack trace / debug text present", "Show a generic error page; log details server-side only."))

    if re.search(r"(api[_-]?key|secret|password)\s*[:=]\s*[\"'][^\"']{8,}", low):
        out.append(finding("critical", "A02", "Possible secret in page source",
                           "key/secret/password assignment found in HTML or JS", "Remove secrets from client code; they are public."))
    return out


def analyze(headers, body="", url=""):
    findings = check_headers(headers, url) + check_cookies(headers, url) + check_body(body, url)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"]))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = max(0, 100 - (counts.get("critical", 0) * 30 + counts.get("high", 0) * 12 +
                          counts.get("medium", 0) * 5 + counts.get("low", 0) * 1))
    return {"url": url, "score": score, "counts": counts, "findings": findings}


def parse_raw_response(text):
    """Split a saved raw HTTP response into status, headers and body."""
    text = text.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = head.splitlines()
    status = lines[0] if lines else ""
    return status.strip(), parse_headers("\n".join(lines[1:])), body


def fetch(url, timeout=TIMEOUT):
    if not re.match(r"^https?://", url, re.I):
        raise ValueError("URL must start with http:// or https://")
    req = urllib.request.Request(url, headers={"User-Agent": "vascan/1.0 (passive header assessment)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw_headers = "\n".join(f"{k}: {v}" for k, v in r.getheaders())
            body = r.read(MAX_BODY).decode("utf-8", "replace")
            return r.status, parse_headers(raw_headers), body, r.geturl()
    except urllib.error.HTTPError as e:
        raw_headers = "\n".join(f"{k}: {v}" for k, v in (e.headers.items() if e.headers else []))
        body = e.read(MAX_BODY).decode("utf-8", "replace") if e.fp else ""
        return e.code, parse_headers(raw_headers), body, url


def render(result):
    lines = [f"Assessment: {result['url'] or '(saved response)'}",
             f"Score: {result['score']}/100   " + "  ".join(f"{k}:{v}" for k, v in sorted(result["counts"].items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))]
    if not result["findings"]:
        lines.append("No issues found by the passive checks.")
        return "\n".join(lines)
    lines.append("")
    for f in result["findings"]:
        lines.append(f"[{f['severity'].upper():8}] {OWASP[f['owasp']]}")
        lines.append(f"  {f['title']}")
        lines.append(f"  evidence: {f['evidence']}")
        lines.append(f"  fix:      {f['fix']}")
        lines.append("")
    return "\n".join(lines).rstrip()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Passive web app vulnerability assessment")
    ap.add_argument("url", nargs="?", help="URL to assess (only ones you own or may test)")
    ap.add_argument("--from-file", help="Analyse a saved raw HTTP response instead of fetching")
    ap.add_argument("--url-for-file", help="URL the saved response came from (enables scheme checks)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=TIMEOUT)
    args = ap.parse_args(argv)
    if not args.url and not args.from_file:
        ap.error("give a URL or --from-file")
    try:
        if args.from_file:
            status, headers, body = parse_raw_response(open(args.from_file, encoding="utf-8", errors="replace").read())
            url = args.url_for_file or ""
        else:
            status, headers, body, url = fetch(args.url, args.timeout)
        result = analyze(headers, body, url)
        result["status"] = status
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(render(result))
        return 1 if any(f["severity"] in ("critical", "high") for f in result["findings"]) else 0
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except urllib.error.URLError as e:
        print(f"error: could not reach {args.url}: {e.reason}", file=sys.stderr)
        return 2
    except TimeoutError:
        print(f"error: timed out after {args.timeout}s", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"error: file not found: {e.filename}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
