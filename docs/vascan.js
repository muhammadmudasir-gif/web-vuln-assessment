// Browser port of vascan.py — same checks, same severities, same OWASP mapping.
(function (root) {
  "use strict";
  const OWASP = {
    A01: "A01:2021 Broken Access Control", A02: "A02:2021 Cryptographic Failures",
    A03: "A03:2021 Injection", A04: "A04:2021 Insecure Design",
    A05: "A05:2021 Security Misconfiguration", A06: "A06:2021 Vulnerable and Outdated Components",
    A07: "A07:2021 Identification and Authentication Failures",
    A08: "A08:2021 Software and Data Integrity Failures",
    A09: "A09:2021 Security Logging and Monitoring Failures",
    A10: "A10:2021 Server-Side Request Forgery",
  };
  const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function finding(sev, owasp, title, evidence, fix) { return { severity: sev, owasp, title, evidence, fix }; }

  function parseHeaders(raw) {
    const headers = {};
    String(raw).split(/\r?\n/).forEach(line => {
      const i = line.indexOf(":");
      if (i === -1) return;
      const name = line.slice(0, i).trim().toLowerCase();
      if (!name || name.includes(" ")) return;
      const value = line.slice(i + 1).trim();
      if (name === "set-cookie" && headers[name] !== undefined) headers[name] += "\n" + value;
      else headers[name] = value;
    });
    return headers;
  }

  function checkHeaders(h, url) {
    url = url || "";
    const out = [];
    if (url.indexOf("http://") === 0) {
      out.push(finding("high", "A02", "Site is served over plain HTTP", "URL scheme is http://", "Serve over HTTPS and redirect http:// to https:// with HSTS."));
    }
    const hsts = h["strict-transport-security"] || "";
    if (!hsts) out.push(finding("high", "A05", "Missing HSTS header", "No Strict-Transport-Security", "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"));
    else {
      const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
      const age = m ? parseInt(m[1], 10) : 0;
      if (age < 15552000) out.push(finding("medium", "A05", "HSTS max-age is short", "max-age=" + age, "Use max-age of at least 15552000 (180 days), ideally 31536000."));
    }
    const csp = h["content-security-policy"] || "";
    if (!csp) out.push(finding("high", "A05", "Missing Content-Security-Policy", "No Content-Security-Policy", "Start with: default-src 'self'; then allowlist only what you need."));
    else {
      const low = csp.toLowerCase();
      if (low.includes("unsafe-inline") && low.includes("script-src")) out.push(finding("medium", "A03", "CSP allows inline scripts", "script-src contains 'unsafe-inline'", "Move inline scripts to files or use nonces/hashes."));
      if (/(script-src|default-src)[^;]*\*/.test(low)) out.push(finding("medium", "A05", "CSP allows any origin", "wildcard in script-src/default-src", "Name the specific origins you load scripts from."));
      if (low.includes("unsafe-eval")) out.push(finding("low", "A03", "CSP allows eval()", "'unsafe-eval' present", "Remove 'unsafe-eval'; it re-enables code-injection paths."));
    }
    const xfo = (h["x-frame-options"] || "").toLowerCase();
    const fa = (h["content-security-policy"] || "").toLowerCase().includes("frame-ancestors");
    if (!xfo && !fa) out.push(finding("medium", "A05", "Clickjacking protection missing", "No X-Frame-Options and no CSP frame-ancestors", "Add X-Frame-Options: DENY, or CSP frame-ancestors 'none'."));
    else if (xfo && xfo !== "deny" && xfo !== "sameorigin") out.push(finding("low", "A05", "Weak X-Frame-Options value", "X-Frame-Options: " + xfo, "Use DENY or SAMEORIGIN."));
    if (!(h["x-content-type-options"] || "").toLowerCase().startsWith("nosniff")) out.push(finding("medium", "A05", "Missing X-Content-Type-Options: nosniff", "Header absent or not nosniff", "Add X-Content-Type-Options: nosniff to stop MIME sniffing."));
    if (!h["referrer-policy"]) out.push(finding("low", "A05", "Missing Referrer-Policy", "No Referrer-Policy", "Add: Referrer-Policy: strict-origin-when-cross-origin"));
    if (!h["permissions-policy"] && !h["feature-policy"]) out.push(finding("info", "A05", "No Permissions-Policy", "Header absent", "Disable features you do not use, e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()"));
    const server = h["server"] || "";
    if (server) {
      if (/\d+\.\d+/.test(server)) out.push(finding("medium", "A06", "Server version disclosed", "Server: " + server, "Return a generic Server header; exact versions help attackers match CVEs."));
      else out.push(finding("info", "A06", "Server header present", "Server: " + server, "Consider removing the banner entirely."));
    }
    ["x-powered-by", "x-aspnet-version", "x-generator"].forEach(p => {
      if (h[p] !== undefined) out.push(finding("low", "A06", "Technology disclosure", p + ": " + h[p], "Remove the " + p + " header."));
    });
    return out;
  }

  function checkCookies(h, url) {
    const out = [];
    const raw = h["set-cookie"];
    if (!raw) return out;
    let cookies = String(raw).split("\n").filter(c => c.includes("=")).map(c => c.trim());
    if (cookies.length === 1) cookies = cookies[0].split(/,(?=[^;=]+?=)/).filter(c => c.includes("=")).map(c => c.trim());
    cookies.forEach(c => {
      const name = c.split("=")[0].trim();
      const low = c.toLowerCase();
      if (!low.includes("secure") && String(url).indexOf("https://") === 0) out.push(finding("high", "A02", "Cookie '" + name + "' is missing Secure", c.slice(0, 160), "Set the Secure flag on '" + name + "' so it is never sent over HTTP."));
      if (!low.includes("httponly")) out.push(finding("medium", "A07", "Cookie '" + name + "' is missing HttpOnly", c.slice(0, 160), "Set HttpOnly on '" + name + "' unless JavaScript genuinely needs it (session cookies never do)."));
      if (!low.includes("samesite")) out.push(finding("medium", "A01", "Cookie '" + name + "' has no SameSite", c.slice(0, 160), "Set SameSite=Lax (or Strict) on '" + name + "' to blunt cross-site request forgery."));
      else if (low.includes("samesite=none") && !low.includes("secure")) out.push(finding("high", "A01", "Cookie '" + name + "' is SameSite=None without Secure", c.slice(0, 160), "SameSite=None requires Secure; browsers reject it otherwise."));
    });
    return out;
  }

  function attrs(tag) {
    const d = {};
    const re = /([\w-]+)\s*=\s*"([^"]*)"|([\w-]+)\s*=\s*'([^']*)'/g;
    let m;
    while ((m = re.exec(tag))) {
      if (m[1]) d[m[1].toLowerCase()] = m[2]; else d[m[3].toLowerCase()] = m[4];
    }
    return d;
  }

  function checkBody(body, url) {
    url = url || "";
    const out = [];
    if (!body) return out;
    const low = String(body).toLowerCase();

    const forms = String(body).match(/<form\b[^>]*>/gi) || [];
    for (const tag of forms) {
      const a = attrs(tag);
      const idx = String(body).indexOf(tag);
      const chunk = String(body).slice(idx, idx + 4000).toLowerCase();
      if (chunk.includes('type="password"') || chunk.includes("type='password'")) {
        if ((a.method || "get").toLowerCase() === "get") {
          out.push(finding("high", "A07", "Password form uses GET", '<form action="' + (a.action || "") + '" method="get">', 'Use method="post" so credentials never appear in the URL or server logs.'));
        }
        break;
      }
    }

    const inputs = String(body).match(/<input\b[^>]*>/gi) || [];
    for (const tag of inputs) {
      const a = attrs(tag);
      if ((a.type || "").toLowerCase() === "password" && (a.autocomplete || "").toLowerCase() === "on") {
        out.push(finding("low", "A07", "Password field allows autocomplete", tag.slice(0, 120), 'Use autocomplete="current-password" or "new-password".'));
        break;
      }
    }

    if (url.indexOf("https://") === 0) {
      const mixed = low.match(/(?:src|href)\s*=\s*["']http:\/\/[^"']+/g);
      if (mixed) out.push(finding("high", "A02", "Mixed content: HTTP resources on an HTTPS page", mixed.slice(0, 3).join(", ").slice(0, 160), "Load every asset over https:// or the padlock is a lie."));
    }

    if (/<title>\s*(index of|directory listing)/.test(low) || (low.includes("parent directory") && low.includes("index of"))) {
      out.push(finding("high", "A01", "Directory listing appears enabled", "<title>Index of ...", "Turn off directory listing in the server config."));
    }

    if (/stack trace|traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|notice: undefined/.test(low)) {
      out.push(finding("medium", "A05", "Verbose error output on the page", "stack trace / debug text present", "Show a generic error page; log details server-side only."));
    }

    if (/(api[_-]?key|secret|password)\s*[:=]\s*["'][^"']{8,}/.test(low)) {
      out.push(finding("critical", "A02", "Possible secret in page source", "key/secret/password assignment found in HTML or JS", "Remove secrets from client code; they are public."));
    }
    return out;
  }

  function analyze(headers, body, url) {
    const findings = checkHeaders(headers, url).concat(checkCookies(headers, url), checkBody(body, url));
    findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || (a.title < b.title ? -1 : a.title > b.title ? 1 : 0));
    const counts = {};
    findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    const score = Math.max(0, 100 - ((counts.critical || 0) * 30 + (counts.high || 0) * 12 + (counts.medium || 0) * 5 + (counts.low || 0) * 1));
    return { url: url || "", score, counts, findings };
  }

  function parseRawResponse(text) {
    const norm = String(text).replace(/\r\n/g, "\n");
    const i = norm.indexOf("\n\n");
    const head = i === -1 ? norm : norm.slice(0, i);
    const body = i === -1 ? "" : norm.slice(i + 2);
    const lines = head.split("\n");
    return { status: (lines[0] || "").trim(), headers: parseHeaders(lines.slice(1).join("\n")), body };
  }

  root.VasEngine = { OWASP, ORDER, parseHeaders, checkHeaders, checkCookies, checkBody, analyze, parseRawResponse };
})(typeof window !== "undefined" ? window : globalThis);
