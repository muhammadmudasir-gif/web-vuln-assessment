import contextlib, io, json, os, socket, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vascan as vs  # noqa: E402

HERE = os.path.dirname(__file__)


def titles(result):
    return [f["title"] for f in result["findings"]]


def hdrs(**kw):
    return {k.lower().replace("_", "-"): v for k, v in kw.items()}


GOOD = hdrs(
    Strict_Transport_Security="max-age=31536000; includeSubDomains",
    Content_Security_Policy="default-src 'self'; frame-ancestors 'none'",
    X_Content_Type_Options="nosniff",
    Referrer_Policy="strict-origin-when-cross-origin",
    Permissions_Policy="camera=()",
)


class TestHeaderParsing(unittest.TestCase):
    def test_case_insensitive(self):
        h = vs.parse_headers("Content-Type: text/html\nSERVER: nginx")
        self.assertEqual(h["server"], "nginx")

    def test_ignores_garbage_lines(self):
        h = vs.parse_headers("no colon here\nX-A: 1\n: novalue\nX-B: 2")
        self.assertEqual(h.get("x-a"), "1")
        self.assertEqual(h.get("x-b"), "2")
        self.assertNotIn("", h)

    def test_keeps_every_set_cookie(self):
        h = vs.parse_headers("Set-Cookie: a=1; Secure\nSet-Cookie: b=2; Secure\nSet-Cookie: c=3")
        self.assertEqual(h["set-cookie"].split("\n"), ["a=1; Secure", "b=2; Secure", "c=3"])

    def test_duplicate_ordinary_header_last_wins(self):
        self.assertEqual(vs.parse_headers("X-A: 1\nX-A: 2")["x-a"], "2")

    def test_crlf(self):
        self.assertEqual(vs.parse_headers("A: 1\r\nB: 2\r\n")["b"], "2")

    def test_value_with_colons(self):
        self.assertEqual(vs.parse_headers("Location: https://x.test/a:b")["location"], "https://x.test/a:b")


class TestHeaders(unittest.TestCase):
    def test_good_config_is_clean(self):
        self.assertEqual(vs.check_headers(GOOD, "https://x.test"), [])

    def test_missing_everything(self):
        t = titles({"findings": vs.check_headers({}, "https://x.test")})
        self.assertIn("Missing HSTS header", t)
        self.assertIn("Missing Content-Security-Policy", t)
        self.assertIn("Clickjacking protection missing", t)

    def test_http_scheme(self):
        self.assertIn("Site is served over plain HTTP", titles({"findings": vs.check_headers(GOOD, "http://x.test")}))

    def test_short_hsts(self):
        f = vs.check_headers(dict(GOOD, **{"strict-transport-security": "max-age=300"}), "https://x.test")
        self.assertIn("HSTS max-age is short", titles({"findings": f}))

    def test_hsts_without_maxage(self):
        f = vs.check_headers(dict(GOOD, **{"strict-transport-security": "includeSubDomains"}), "https://x.test")
        self.assertIn("HSTS max-age is short", titles({"findings": f}))

    def test_csp_unsafe_inline(self):
        f = vs.check_headers(dict(GOOD, **{"content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}), "https://x.test")
        self.assertIn("CSP allows inline scripts", titles({"findings": f}))

    def test_csp_wildcard(self):
        f = vs.check_headers(dict(GOOD, **{"content-security-policy": "script-src *; frame-ancestors 'none'"}), "https://x.test")
        self.assertIn("CSP allows any origin", titles({"findings": f}))

    def test_csp_unsafe_eval(self):
        f = vs.check_headers(dict(GOOD, **{"content-security-policy": "default-src 'self'; script-src 'unsafe-eval'; frame-ancestors 'none'"}), "https://x.test")
        self.assertIn("CSP allows eval()", titles({"findings": f}))

    def test_frame_ancestors_satisfies_clickjacking(self):
        h = dict(GOOD)
        self.assertNotIn("Clickjacking protection missing", titles({"findings": vs.check_headers(h, "https://x.test")}))

    def test_weak_xfo(self):
        h = dict(GOOD, **{"x-frame-options": "ALLOWALL"})
        self.assertIn("Weak X-Frame-Options value", titles({"findings": vs.check_headers(h, "https://x.test")}))

    def test_server_version_vs_bare(self):
        f = vs.check_headers(dict(GOOD, server="nginx/1.18.0"), "https://x.test")
        self.assertIn("Server version disclosed", titles({"findings": f}))
        f2 = vs.check_headers(dict(GOOD, server="nginx"), "https://x.test")
        self.assertIn("Server header present", titles({"findings": f2}))

    def test_powered_by(self):
        f = vs.check_headers(dict(GOOD, **{"x-powered-by": "Express"}), "https://x.test")
        self.assertIn("Technology disclosure", titles({"findings": f}))

    def test_every_finding_has_a_real_owasp_category_and_fix(self):
        for f in vs.check_headers({}, "http://x.test") + vs.check_cookies({"set-cookie": "a=1"}, "https://x.test"):
            self.assertIn(f["owasp"], vs.OWASP)
            self.assertTrue(f["fix"] and f["evidence"])


class TestCookies(unittest.TestCase):
    def test_missing_flags_all_reported(self):
        t = titles({"findings": vs.check_cookies({"set-cookie": "sid=abc"}, "https://x.test")})
        self.assertIn("Cookie 'sid' is missing Secure", t)
        self.assertIn("Cookie 'sid' is missing HttpOnly", t)
        self.assertIn("Cookie 'sid' has no SameSite", t)

    def test_fully_flagged_cookie_is_clean(self):
        h = {"set-cookie": "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}
        self.assertEqual(vs.check_cookies(h, "https://x.test"), [])

    def test_secure_not_required_on_http(self):
        h = {"set-cookie": "sid=abc; HttpOnly; SameSite=Lax"}
        self.assertNotIn("Cookie 'sid' is missing Secure", titles({"findings": vs.check_cookies(h, "http://x.test")}))

    def test_multiple_cookies_each_checked(self):
        h = {"set-cookie": "a=1; Secure; HttpOnly; SameSite=Lax\nb=2"}
        t = titles({"findings": vs.check_cookies(h, "https://x.test")})
        self.assertTrue(any("'b'" in x for x in t))
        self.assertFalse(any("'a'" in x for x in t))

    def test_samesite_none_without_secure(self):
        h = {"set-cookie": "a=1; HttpOnly; SameSite=None"}
        self.assertIn("Cookie 'a' is SameSite=None without Secure", titles({"findings": vs.check_cookies(h, "https://x.test")}))

    def test_no_cookie_header(self):
        self.assertEqual(vs.check_cookies({}, "https://x.test"), [])


class TestBody(unittest.TestCase):
    def test_password_form_get(self):
        body = '<form action="/login" method="get"><input type="password" name="p"></form>'
        self.assertIn("Password form uses GET", titles({"findings": vs.check_body(body, "https://x.test")}))

    def test_password_form_post_ok(self):
        body = '<form action="/login" method="post"><input type="password" name="p"></form>'
        self.assertNotIn("Password form uses GET", titles({"findings": vs.check_body(body, "https://x.test")}))

    def test_default_method_is_get(self):
        body = '<form action="/login"><input name="p" type="password"></form>'
        self.assertIn("Password form uses GET", titles({"findings": vs.check_body(body, "https://x.test")}))

    def test_mixed_content_only_on_https(self):
        body = '<script src="http://cdn.test/x.js"></script>'
        self.assertIn("Mixed content: HTTP resources on an HTTPS page", titles({"findings": vs.check_body(body, "https://x.test")}))
        self.assertNotIn("Mixed content: HTTP resources on an HTTPS page", titles({"findings": vs.check_body(body, "http://x.test")}))

    def test_relative_script_is_fine(self):
        self.assertEqual(vs.check_body('<script src="/app.js"></script>', "https://x.test"), [])

    def test_directory_listing(self):
        self.assertIn("Directory listing appears enabled", titles({"findings": vs.check_body("<title>Index of /files</title>", "https://x.test")}))

    def test_verbose_error(self):
        body = "Traceback (most recent call last):\n  File x"
        self.assertIn("Verbose error output on the page", titles({"findings": vs.check_body(body, "https://x.test")}))

    def test_secret_in_source(self):
        for snippet in ['var api_key = "abcdef1234567890";', "const secret: 'topsecretvalue'"]:
            self.assertIn("Possible secret in page source", titles({"findings": vs.check_body(snippet, "https://x.test")}), snippet)

    def test_short_value_is_not_a_secret(self):
        self.assertNotIn("Possible secret in page source", titles({"findings": vs.check_body('api_key="short"', "https://x.test")}))

    def test_password_autocomplete_on(self):
        body = '<input type="password" autocomplete="on">'
        self.assertIn("Password field allows autocomplete", titles({"findings": vs.check_body(body, "https://x.test")}))

    def test_empty_body(self):
        self.assertEqual(vs.check_body("", "https://x.test"), [])

    def test_unicode_body_does_not_crash(self):
        vs.check_body("<p>日本語 🎉 café</p>", "https://x.test")


class TestScoring(unittest.TestCase):
    def test_clean_scores_100(self):
        r = vs.analyze(GOOD, "", "https://x.test")
        self.assertEqual(r["score"], 100)

    def test_critical_costs_30(self):
        r = vs.analyze({}, 'api_key = "abcdef1234567890"', "https://x.test")
        self.assertLessEqual(r["score"], 70)

    def test_score_never_negative(self):
        body = 'api_key = "abcdef1234567890"' + '<form method="get"><input type="password"></form>' + '<script src="http://x/y.js"></script>'
        self.assertGreaterEqual(vs.analyze({}, body, "http://x.test")["score"], 0)

    def test_findings_sorted_by_severity(self):
        r = vs.analyze({}, 'api_key = "abcdef1234567890"', "http://x.test")
        order = [vs.SEVERITY_ORDER[f["severity"]] for f in r["findings"]]
        self.assertEqual(order, sorted(order))

    def test_counts_match_findings(self):
        r = vs.analyze({}, "", "http://x.test")
        self.assertEqual(sum(r["counts"].values()), len(r["findings"]))


class TestRawResponse(unittest.TestCase):
    def test_parse_sample(self):
        status, headers, body = vs.parse_raw_response(open(os.path.join(HERE, "..", "samples", "juice-shop-like.txt")).read())
        self.assertIn("200", status)
        self.assertIn("nginx", headers["server"])
        self.assertIn("<html>", body)

    def test_hardened_sample_is_clean(self):
        _, headers, body = vs.parse_raw_response(open(os.path.join(HERE, "..", "samples", "hardened.txt")).read())
        r = vs.analyze(headers, body, "https://x.test")
        self.assertEqual([f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")], [])

    def test_garbage_file_does_not_crash(self):
        status, headers, body = vs.parse_raw_response("not an http response at all")
        self.assertEqual(headers, {})
        vs.analyze(headers, body, "")

    def test_empty_file(self):
        status, headers, body = vs.parse_raw_response("")
        self.assertEqual((headers, body), ({}, ""))


class TestCLI(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = vs.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_json_output(self):
        code, out, _ = self.run_cli("--from-file", os.path.join(HERE, "..", "samples", "juice-shop-like.txt"), "--json")
        d = json.loads(out)
        self.assertEqual(code, 1)
        self.assertIn("findings", d)
        self.assertTrue(all("owasp" in f for f in d["findings"]))

    def test_exit_0_when_no_high_findings(self):
        code, out, _ = self.run_cli("--from-file", os.path.join(HERE, "..", "samples", "hardened.txt"))
        self.assertEqual(code, 0)

    def test_bad_scheme_rejected(self):
        code, _, err = self.run_cli("ftp://x.test")
        self.assertEqual(code, 2)
        self.assertIn("http://", err)

    def test_missing_file(self):
        code, _, err = self.run_cli("--from-file", "nope.txt")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_no_arguments_errors(self):
        code, _, _ = self.run_cli()
        self.assertEqual(code, 2)

    def test_url_for_file_enables_mixed_content_check(self):
        _, out, _ = self.run_cli("--from-file", os.path.join(HERE, "..", "samples", "juice-shop-like.txt"), "--url-for-file", "https://x.test", "--json")
        self.assertIn("Mixed content: HTTP resources on an HTTPS page", [f["title"] for f in json.loads(out)["findings"]])


class TestLiveFetch(unittest.TestCase):
    """A real local HTTP server, so fetch() is tested against actual sockets."""

    @classmethod
    def setUpClass(cls):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/boom":
                    self.send_response(500); self.end_headers(); self.wfile.write(b"error"); return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "testserver/9.9")
                self.send_header("Set-Cookie", "a=1")
                self.send_header("Set-Cookie", "b=2; Secure; HttpOnly; SameSite=Lax")
                self.end_headers()
                self.wfile.write(b"<html><title>hi</title></html>")
            def log_message(self, *a): pass
        cls.srv = HTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_fetch_real_page(self):
        status, headers, body, url = vs.fetch(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["server"], "testserver/9.9")
        self.assertIn("hi", body)
        r = vs.analyze(headers, body, url)
        self.assertIn("Server version disclosed", [f["title"] for f in r["findings"]])
        self.assertTrue(any("'a'" in f["title"] for f in r["findings"]), "cookie a checked")
        self.assertFalse(any("'b'" in f["title"] for f in r["findings"]), "cookie b is fine")

    def test_http_error_still_analysed(self):
        status, headers, body, url = vs.fetch(f"http://127.0.0.1:{self.port}/boom")
        self.assertEqual(status, 500)
        vs.analyze(headers, body, url)

    def test_connection_refused(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); dead = s.getsockname()[1]; s.close()
        with self.assertRaises(Exception):
            vs.fetch(f"http://127.0.0.1:{dead}/", timeout=2)

    def test_cli_against_local_server(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vs.main([f"http://127.0.0.1:{self.port}/", "--json"])
        d = json.loads(out.getvalue())
        self.assertIn("score", d)
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
