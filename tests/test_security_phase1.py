"""Phase 1 security-remediation tests (SECURITY_AUDIT_PLAN.md, items 1-3).

The repo ships no Python test suite, so these are the first ones. They are
deliberately runnable with the standard library alone (``python3 -m unittest
discover -s tests -v``); the two Flask request-context tests are skipped when
Flask is not installed.

``cps/reverseproxy.py`` is loaded in isolation with a stubbed ``cps``
package, because importing the real ``cps`` package pulls in the whole
application stack (Flask, SQLAlchemy, ...). The middleware under test only
needs ``cps.logger``, ``cps.config`` and the real
``cps.reverse_proxy_auth`` module, all of which are stubbed/loaded here.
"""

import io
import os
import re
import sys
import threading
import types
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CPS_DIR = os.path.join(REPO_ROOT, "cps")

try:
    import importlib.util as _importlib_util
    FLASK_AVAILABLE = _importlib_util.find_spec("flask") is not None
except Exception:
    FLASK_AVAILABLE = False


def _load_reverseproxy():
    """Load the real reverseproxy module against a stub ``cps`` package.

    Returns (ReverseProxied class, config stub) so tests can tweak the
    trusted-proxy config per test.
    """
    import importlib.util
    import logging

    if "cps" not in sys.modules:
        pkg = types.ModuleType("cps")
        pkg.__path__ = [CPS_DIR]
        sys.modules["cps"] = pkg
    pkg = sys.modules["cps"]

    logger_mod = types.ModuleType("cps.logger")
    logger_mod.create = lambda: logging.getLogger("test.reverseproxy")
    sys.modules["cps.logger"] = logger_mod
    pkg.logger = logger_mod

    config = types.SimpleNamespace(
        config_reverse_proxy_login_header_name="",
        config_reverse_proxy_login_secret_header_name="",
        config_allow_reverse_proxy_header_login=False,
        config_reverse_proxy_trusted_ips="127.0.0.1,::1",
    )
    pkg.config = config

    for name in ("cps.reverse_proxy_auth", "cps.reverseproxy"):
        if name in sys.modules:
            del sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        "cps.reverse_proxy_auth", os.path.join(CPS_DIR, "reverse_proxy_auth.py"))
    auth_mod = importlib.util.module_from_spec(spec)
    sys.modules["cps.reverse_proxy_auth"] = auth_mod
    spec.loader.exec_module(auth_mod)

    spec = importlib.util.spec_from_file_location(
        "cps.reverseproxy", os.path.join(CPS_DIR, "reverseproxy.py"))
    rp_mod = importlib.util.module_from_spec(spec)
    sys.modules["cps.reverseproxy"] = rp_mod
    spec.loader.exec_module(rp_mod)
    return rp_mod.ReverseProxied, config


ReverseProxied, CONFIG = _load_reverseproxy()


def _environ(remote_addr="127.0.0.1", headers=None, path="/", script_name=""):
    env = {
        "REQUEST_METHOD": "GET",
        "SCRIPT_NAME": script_name,
        "PATH_INFO": path,
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "8083",
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(b""),
        "REMOTE_ADDR": remote_addr,
        "HTTP_HOST": "localhost:8083",
    }
    for name, value in (headers or {}).items():
        env["HTTP_" + name.upper().replace("-", "_")] = value
    return env


def _start_response(status, headers, exc_info=None):
    return None


class ReverseProxyTest(unittest.TestCase):
    def setUp(self):
        CONFIG.config_reverse_proxy_trusted_ips = "127.0.0.1,::1"

    def _run(self, middleware, environ):
        seen = {}

        def app(env, start_response):
            seen.update(env)
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]

        wrapped = middleware(app)
        body = b"".join(wrapped(environ, _start_response))
        self.assertEqual(body, b"ok")
        return seen

    def test_untrusted_peer_cannot_override_script_name_scheme_or_host(self):
        """Item 2: proxy headers from an untrusted peer must be ignored."""
        seen = self._run(ReverseProxied, _environ(
            remote_addr="203.0.113.9",
            headers={
                "X-Script-Name": "/evil",
                "X-Scheme": "https",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "evil.example.org",
            },
            path="/evil/books",
        ))
        self.assertEqual(seen.get("SCRIPT_NAME", ""), "")
        self.assertEqual(seen["PATH_INFO"], "/evil/books")
        self.assertEqual(seen["wsgi.url_scheme"], "http")
        self.assertEqual(seen["HTTP_HOST"], "localhost:8083")
        self.assertIs(seen["CW_IS_PROXIED"], False)

    def test_trusted_peer_headers_are_honoured(self):
        seen = self._run(ReverseProxied, _environ(
            remote_addr="127.0.0.1",
            headers={
                "X-Script-Name": "/prefix",
                "X-Scheme": "https",
                "X-Forwarded-Host": "library.example.org",
            },
            path="/prefix/books",
        ))
        self.assertEqual(seen["SCRIPT_NAME"], "/prefix")
        self.assertEqual(seen["PATH_INFO"], "/books")
        self.assertEqual(seen["wsgi.url_scheme"], "https")
        self.assertEqual(seen["HTTP_HOST"], "library.example.org")
        self.assertIs(seen["CW_IS_PROXIED"], True)

    def test_trusted_cidr_matching(self):
        CONFIG.config_reverse_proxy_trusted_ips = "10.0.0.0/8"
        seen = self._run(ReverseProxied, _environ(
            remote_addr="10.1.2.3", headers={"X-Script-Name": "/prefix"}))
        self.assertEqual(seen["SCRIPT_NAME"], "/prefix")
        seen = self._run(ReverseProxied, _environ(
            remote_addr="192.0.2.1", headers={"X-Script-Name": "/prefix"}))
        self.assertEqual(seen.get("SCRIPT_NAME", ""), "")

    def test_env_fallback_still_works_for_untrusted_peer(self):
        """PROXY_* env vars are local admin config, not client input."""
        seen = self._run(
            lambda app: ReverseProxied(app, script_name="/env",
                                       scheme="https",
                                       forwarded_host="example.com"),
            _environ(remote_addr="203.0.113.9"),
        )
        self.assertEqual(seen["SCRIPT_NAME"], "/env")
        self.assertEqual(seen["wsgi.url_scheme"], "https")
        self.assertEqual(seen["HTTP_HOST"], "example.com")
        self.assertIs(seen["CW_IS_PROXIED"], True)

    def test_untrusted_x_forwarded_for_is_ignored(self):
        seen = self._run(ReverseProxied, _environ(
            remote_addr="203.0.113.9",
            headers={"X-Forwarded-For": "198.51.100.7"},
        ))
        self.assertEqual(seen["REMOTE_ADDR"], "203.0.113.9")

    def test_concurrent_requests_do_not_leak_script_name(self):
        """Item 2: per-request state must not live on the shared instance."""
        middleware = ReverseProxied
        barrier = threading.Barrier(2)
        results = {}
        errors = []

        def call(prefix):
            try:
                seen_holder = {}

                def app(env, start_response):
                    barrier.wait(timeout=10)
                    seen_holder.update(env)
                    start_response("200 OK", [])
                    return [b"ok"]

                wrapped = middleware(app)
                b"".join(wrapped(_environ(
                    remote_addr="127.0.0.1",
                    headers={"X-Script-Name": prefix},
                    path=prefix + "/books",
                ), _start_response))
                results[prefix] = seen_holder
            except Exception as exc:  # noqa: BLE001 - record thread errors
                errors.append(exc)

        threads = [threading.Thread(target=call, args=(p,))
                   for p in ("/a", "/b")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        self.assertEqual(errors, [])
        self.assertEqual(results["/a"]["SCRIPT_NAME"], "/a")
        self.assertEqual(results["/a"]["PATH_INFO"], "/books")
        self.assertEqual(results["/b"]["SCRIPT_NAME"], "/b")
        self.assertEqual(results["/b"]["PATH_INFO"], "/books")
        # No per-request attributes may be stored on the shared instance.
        probe = middleware(lambda env, sr: [b""])
        self.assertNotIn("script_name", vars(probe))
        self.assertNotIn("proxied", vars(probe))


@unittest.skipUnless(FLASK_AVAILABLE, "Flask is not installed")
class ReverseProxyFlaskTest(unittest.TestCase):
    """Item 2: script_name/is_proxied read from the request context."""

    def test_properties_follow_the_request_not_the_instance(self):
        from flask import Flask, current_app, jsonify

        app = Flask(__name__)

        @app.route("/whoami")
        def whoami():
            return jsonify({
                "script_name": current_app.wsgi_app.script_name,
                "is_proxied": current_app.wsgi_app.is_proxied,
            })

        app.wsgi_app = ReverseProxied(app.wsgi_app)
        client = app.test_client()

        resp = client.get("/whoami", headers={"X-Script-Name": "/lib"},
                          environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(resp.get_json(),
                         {"script_name": "/lib", "is_proxied": True})

        # A second request without proxy headers must not inherit the
        # previous request's prefix (no cross-request leakage).
        resp = client.get("/whoami",
                          environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(resp.get_json(),
                         {"script_name": "/", "is_proxied": False})

        # And an untrusted peer's headers must not take effect either.
        resp = client.get("/whoami", headers={"X-Script-Name": "/evil"},
                          environ_base={"REMOTE_ADDR": "203.0.113.9"})
        self.assertEqual(resp.get_json(),
                         {"script_name": "/", "is_proxied": False})


class TxtServingTest(unittest.TestCase):
    """Item 1: static guards on the .txt serving path in cps/web.py."""

    def test_txt_response_is_plain_text_with_sandbox_csp(self):
        with open(os.path.join(CPS_DIR, "web.py"), encoding="utf-8") as f:
            source = f.read()
        start = source.index("def serve_book(")
        end = source.index("def download_link(", start)
        serve_book = source[start:end]
        self.assertIn("response.headers['Content-Type'] = 'text/plain; charset=utf-8'",
                      serve_book)
        self.assertIn("default-src 'none'; sandbox", serve_book)
        # The global after_request handler must apply the same sandbox CSP
        # (it would otherwise overwrite the view's header).
        start = source.index("def add_security_headers(")
        end = source.index("web = Blueprint(", start)
        headers_fn = source[start:end]
        self.assertIn("default-src 'none'; sandbox", headers_fn)
        self.assertIn('X-Content-Type-Options', headers_fn)
        self.assertIn("'nosniff'", headers_fn)


class KoboProxyAuthTest(unittest.TestCase):
    """Item 3: static guards on the Kobo store-proxy routes in cps/kobo.py."""

    PROXY_HANDLERS = [
        "HandleUnimplementedRequest",
        "HandleUserRequest",
        "handle_benefits",
        "handle_getests",
        "HandleProductsRequest",
    ]

    def test_proxy_handlers_require_kobo_auth(self):
        with open(os.path.join(CPS_DIR, "kobo.py"), encoding="utf-8") as f:
            source = f.read()
        for name in self.PROXY_HANDLERS:
            match = re.search(r"(?m)^def %s\(" % re.escape(name), source)
            self.assertIsNotNone(match, "handler %s not found" % name)
            decorators = source[max(0, match.start() - 2000):match.start()]
            # Only the decorator block directly above the def counts.
            decorators = decorators[decorators.rfind("\n\n") + 1:]
            self.assertIn("@requires_kobo_auth", decorators,
                          "%s lacks @requires_kobo_auth" % name)

    def test_no_premature_rate_limit_clear_in_kobo_routes(self):
        with open(os.path.join(CPS_DIR, "kobo.py"), encoding="utf-8") as f:
            source = f.read()
        self.assertNotIn("limiter.limiter.clear", source,
                         "unauthenticated handlers must not clear rate limits; "
                         "requires_kobo_auth clears them only after auth succeeds")

    def test_rate_limit_clear_only_after_auth_in_kobo_auth(self):
        with open(os.path.join(CPS_DIR, "kobo_auth.py"), encoding="utf-8") as f:
            source = f.read()
        start = source.index("def requires_kobo_auth(")
        self.assertIn("limiter.limiter.clear", source[start:])


if __name__ == "__main__":
    unittest.main()
