# Web App Vulnerability Assessment

A passive, OWASP-mapped security assessment for a web app's responses: missing headers, unsafe cookies, mixed content, leaked secrets and verbose errors, each with the exact fix.

**Live demo:** https://muhammadmudasir-gif.github.io/web-vuln-assessment/
**CLI:** `python vascan.py https://your-app.example`

## What "passive" means here

It requests a page once, the way a browser would, and reads what comes back. It does not fuzz, brute force, crawl, or attack. That makes it safe to run against your own app, and it is the same first pass a real assessor does before anything invasive.

## Usage

```bash
python vascan.py https://your-app.example
python vascan.py https://your-app.example --json
python vascan.py --from-file response.txt --url-for-file https://your-app.example
```

```
Assessment: https://your-app.example
Score: 9/100   critical:1  high:2  medium:7  low:2  info:1

[CRITICAL] A02:2021 Cryptographic Failures
  Possible secret in page source
  evidence: key/secret/password assignment found in HTML or JS
  fix:      Remove secrets from client code; they are public.
```

Exit code is 1 when anything critical or high is found, so it works as a CI gate.

## Checks

| Area | Examples | OWASP |
|---|---|---|
| Transport | plain HTTP, missing or short HSTS | A02, A05 |
| Headers | CSP missing / `unsafe-inline` / wildcard / `unsafe-eval`, clickjacking, `nosniff`, `Referrer-Policy`, `Permissions-Policy` | A03, A05 |
| Cookies | missing `Secure`/`HttpOnly`/`SameSite`, `SameSite=None` without `Secure` | A01, A02, A07 |
| Markup | password form using GET, password autocomplete, mixed content, directory listing | A01, A02, A07 |
| Disclosure | `Server` version, `X-Powered-By`, secrets in source, stack traces on the page | A02, A05, A06 |

Severity weights feed a 0-100 score, and every finding carries a concrete fix rather than a vague warning.

## Testing

```bash
python -m unittest discover -s tests    # 56 tests
```

The suite runs a **real local HTTP server** so `fetch()` is tested against actual sockets (200 and 500 responses, refused connections), plus header-parsing edge cases (duplicate headers, CRLF, values containing colons), all header/cookie/body checks, score bounds, malformed saved responses, and CLI exit codes.

Two bugs the tests caught during development, both of which hid real findings:

- **Only the last `Set-Cookie` was kept.** A response with `token=...` then `language=...` reported findings for one cookie only, silently hiding a session cookie with no `HttpOnly`.
- **Mixed content was skipped for saved responses.** Scheme-dependent checks now run when you pass `--url-for-file`.

The browser demo and the CLI share one rule set; a parity test requires identical scores and identical finding lists across 246 combinations.

## Honest limits

- It reads one page, not a crawl. Deep pages need their own runs.
- Header and markup checks cannot prove an app is secure; they catch misconfiguration, not logic flaws like broken access control in a specific endpoint.
- The score is a rough prioritisation aid, not a certification.
- Only assess applications you own or are permitted to test.
