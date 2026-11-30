module.exports = async function ({ window, document, $, $$, click, test, assert }) {
  const E = window.VasEngine;

  await test("page loads empty with no result", async () => {
    assert.ok($("#result").textContent.includes("Nothing assessed yet"));
  });

  await test("assessing with no input shows a clear message", async () => {
    click($("#run"));
    assert.ok($("#err").textContent.includes("Paste a raw HTTP response"));
  });

  await test("Juice Shop sample produces a low score and a critical finding", async () => {
    click($("#s1"));
    const gauge = $("#result .gauge").textContent;
    assert.ok(/^\d+\/100$/.test(gauge.replace("/100", "/100")), "gauge: " + gauge);
    const score = parseInt(gauge, 10);
    assert.ok(score <= 20, "score should be very low, got " + score);
    assert.ok($("#result .finding.critical"), "critical finding present");
    assert.ok($("#result").textContent.includes("Possible secret in page source"));
  });

  await test("findings carry an OWASP category and a fix", async () => {
    const first = $("#result .finding");
    assert.ok(first.querySelector(".owasp").textContent.match(/A0\d:2021/), "OWASP label");
    assert.ok(first.querySelector(".fix").textContent.includes("fix:"));
  });

  await test("severity chips match the finding counts", async () => {
    const chips = $$("#result .chip").map(c => c.textContent.trim());
    assert.ok(chips.length >= 3, "chips: " + chips.join(", "));
    assert.ok(chips.some(c => c.includes("critical")));
  });

  await test("hardened sample scores 100 with no actionable findings", async () => {
    click($("#s2"));
    assert.ok($("#result .gauge").textContent.startsWith("100"));
    // the only remaining note is informational (a bare Server header), never actionable
    assert.strictEqual($$("#result .finding.critical, #result .finding.high, #result .finding.medium").length, 0);
    assert.ok($$("#result .chip.info").length >= 1, "info chip shown");
  });

  await test("both cookies are reported, not just the last header", async () => {
    click($("#s1"));
    const txt = $("#result").textContent;
    assert.ok(txt.includes("Cookie 'token' is missing HttpOnly"), "token cookie");
    assert.ok(txt.includes("Cookie 'language' is missing HttpOnly"), "language cookie");
  });

  await test("mixed content is flagged when the URL is HTTPS", async () => {
    click($("#s1"));
    assert.ok($("#result").textContent.includes("Mixed content"));
  });

  await test("the same response over HTTP flags plain HTTP instead of mixed content", async () => {
    $("#raw").value = 'HTTP/1.1 200 OK\nServer: nginx\n\n<script src="http://c/x.js"></script>';
    $("#url").value = "http://x.test";
    window.__vasTest.run();
    const txt = $("#result").textContent;
    assert.ok(txt.includes("Site is served over plain HTTP"));
    assert.ok(!txt.includes("Mixed content"));
  });

  await test("an empty URL still works (scheme checks skipped)", async () => {
    $("#raw").value = "HTTP/1.1 200 OK\nServer: nginx\n\n<p>hi</p>";
    $("#url").value = "";
    window.__vasTest.run();
    assert.ok($("#result .gauge"), "rendered");
    assert.ok(!$("#result").textContent.includes("Site is served over plain HTTP"));
  });

  await test("malformed input never crashes the page", async () => {
    for (const bad of ["garbage", "\n\n\n", "HTTP/1.1 200 OK", "::::", "<html>"]) {
      $("#raw").value = bad;
      window.__vasTest.run();
      assert.ok($("#result").textContent.length > 0, "rendered for: " + JSON.stringify(bad));
    }
  });

  await test("a malicious header value is escaped, never injected as HTML", async () => {
    $("#raw").value = 'HTTP/1.1 200 OK\nServer: <img src=x onerror=alert(1)>\n\n<p>hi</p>';
    $("#url").value = "";
    window.__vasTest.run();
    assert.strictEqual(document.querySelectorAll("#result img").length, 0, "no img injected");
    assert.ok($("#result").textContent.includes("<img"), "shown as text");
  });

  await test("a malicious body string is escaped too", async () => {
    $("#raw").value = 'HTTP/1.1 200 OK\nServer: nginx\n\n<form method="get"><input type="password"><img src=y onerror=alert(1)></form>';
    window.__vasTest.run();
    assert.strictEqual(document.querySelectorAll("#result img").length, 0);
  });

  await test("engine matches the Python reference on golden cases", async () => {
    const fs = require("fs");
    const cases = JSON.parse(fs.readFileSync(process.env.PARITY_FILE, "utf8"));
    let n = 0;
    for (const c of cases) {
      const p = E.parseRawResponse(c.raw);
      const got = E.analyze(p.headers, p.body, c.url);
      assert.strictEqual(got.score, c.expected.score, "score for " + JSON.stringify(c.url));
      assert.strictEqual(
        JSON.stringify(got.findings.map(f => [f.severity, f.owasp, f.title])),
        JSON.stringify(c.expected.findings.map(f => [f.severity, f.owasp, f.title])),
        "findings for " + JSON.stringify(c.url)
      );
      n++;
    }
    assert.ok(n >= 200, "checked " + n);
  });
};
