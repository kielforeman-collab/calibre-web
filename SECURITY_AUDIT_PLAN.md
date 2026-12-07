# Calibre-Web Security Audit & Remediation Plan

**Date:** 2026-12-07  
**Scope:** Static source-code security review of `cps/` and templates.

---

## Summary of Findings

| # | Severity | Finding | Primary Location(s) |
|---|----------|---------|---------------------|
| 1 | High | Stored XSS when serving `.txt` books (`Content-Type: text/html`) | `cps/web.py:1208-1258` |
| 2 | High | Untrusted proxy headers & cross-request state poisoning in `ReverseProxied` | `cps/reverseproxy.py:107-173`, `cps/__init__.py:121-124` |
| 3 | High | Unauthenticated, un-rate-limited Kobo Store proxy endpoints | `cps/kobo.py:985-1052` |
| 4 | Medium | `X-Forwarded-For` IP spoofing behind trusted proxies & unsanitized log injection | `cps/reverseproxy.py:132-141`, `cps/usermanagement.py:56-57`, `cps/web.py:1437-1464` |
| 5 | Medium | Login rate-limiting gaps, unauthenticated password overwrite, and password reflection | `cps/web.py:1404-1465` |
| 6 | Medium | Remote login token-type confusion & missing rate limiting | `cps/remotelogin.py:41-59,76-87,117-155`, `cps/ub.py:528-544` |
| 7 | Medium | Windows subprocess argument injection via manual quoting | `cps/subproc_wrapper.py:51-63` |
| 8 | Medium | Weak CSP, missing `Secure` cookie flags, and unrestricted `style` attribute | `cps/web.py:91-115`, `cps/__init__.py:88-95`, `cps/clean_html.py:40-60` |
| 9 | Low | Manual JSON interpolation in OPDS template | `cps/templates/json.txt:25`, `cps/opds.py:455` |
| 10 | Low | Unbounded upload memory usage & predictable temp directory | `cps/__init__.py:87-95`, `cps/file_helper.py:47-88` |
| 11 | Low | `load_user` null-dereference & empty session key fallback | `cps/usermanagement.py:154-166` |
| 12 | Low | Self-updater archive extraction without path/signature verification | `cps/updater.py:82-92` |

---

## Phased Remediation Plan

### Phase 1: High Severity Fixes (Immediate)

1. **Enforce `text/plain` on `.txt` book serving (`cps/web.py:1236-1249`)**
   - **Problem:** `make_response(text_data)` defaults to `Content-Type: text/html; charset=utf-8`, allowing uploaded or imported `.txt` books containing HTML/JavaScript to execute in the application origin.
   - **Action:**
     - Set `response.headers['Content-Type'] = 'text/plain; charset=utf-8'` on the `TXT` response in `serve_book()`.
     - Add `Content-Security-Policy: sandbox` (or `default-src 'none'`) for raw book-serving responses where active content is not required.
   - **Verification:** Request `/show/<book_id>/txt` and verify `Content-Type: text/plain; charset=utf-8` and `X-Content-Type-Options: nosniff`.

2. **Restrict proxy header trust and remove shared mutable state in `ReverseProxied` (`cps/reverseproxy.py:107-173`, `cps/__init__.py:121-124`)**
   - **Problem:** `HTTP_X_SCRIPT_NAME`, `HTTP_X_SCHEME`, `HTTP_X_FORWARDED_PROTO`, and `HTTP_X_FORWARDED_HOST` are trusted unconditionally from any remote client. `self.script_name` and `self.proxied` are mutated on the shared middleware singleton per request and read in `ScriptNameSessionInterface.get_cookie_path()`, causing race conditions and cross-request cookie path poisoning.
   - **Action:**
     - Gate `HTTP_X_SCRIPT_NAME`, `HTTP_X_SCHEME`, `HTTP_X_FORWARDED_PROTO`, and `HTTP_X_FORWARDED_HOST` behind `is_trusted_proxy_source(direct_peer_addr, trusted_proxy_config)`.
     - Store per-request `script_name` and `proxied` state in WSGI `environ` (e.g., `environ["SCRIPT_NAME"]` / `environ["CW_IS_PROXIED"]`) rather than instance attributes on `ReverseProxied`.
     - Update `ScriptNameSessionInterface.get_cookie_path()` to read `request.script_root or "/"` (from the active request context).
   - **Verification:** Add unit tests verifying untrusted peers cannot override `Host`, `Scheme`, or `SCRIPT_NAME`, and concurrent requests do not leak `script_name` across sessions.

3. **Authenticate and rate-limit Kobo proxy endpoints (`cps/kobo.py:985-1052`)**
   - **Problem:** `HandleUnimplementedRequest`, `HandleUserRequest`, `handle_benefits`, `handle_getests`, and `HandleProductsRequest` lack `@requires_kobo_auth`, are `@csrf.exempt`, and unconditionally clear rate limits before proxying requests to `https://storeapi.kobo.com`.
   - **Action:**
     - Add `@requires_kobo_auth` to all Kobo proxy routes.
     - Remove premature `limiter.limiter.clear(...)` calls from unauthenticated handlers so rate limits are only cleared inside `requires_kobo_auth` after token verification succeeds.
   - **Verification:** Confirm unauthenticated requests to `/kobo/<invalid>/v1/products/...` and `/kobo/<invalid>/v1/library/...` return `401` and do not trigger outbound requests to `storeapi.kobo.com`.

---

### Phase 2: Medium Severity Fixes (Short-Term)

4. **Fix `X-Forwarded-For` parsing and sanitize IP logging (`cps/reverseproxy.py:132-141`, `cps/usermanagement.py:56-57`, `cps/web.py:1437-1464`)**
   - **Problem:** Taking `forwarded_for.split(",")[0]` trusts the client-supplied leftmost IP rather than the rightmost untrusted hop. Route handlers also log raw `X-Forwarded-For` headers directly.
   - **Action:**
     - Parse `X-Forwarded-For` from right to left, selecting the first IP not in `trusted_proxy_config` (or migrate to `werkzeug.middleware.proxy_fix.ProxyFix`).
     - Replace `request.headers.get('X-Forwarded-For', request.remote_addr)` in `usermanagement.py` and `web.py` with `request.remote_addr`.
   - **Verification:** Test multi-hop `X-Forwarded-For` headers and confirm spoofed leftmost IPs are ignored.

5. **Harden login rate limiting and password reset flow (`cps/web.py:1404-1465`)**
   - **Problem:** `/login` rate-limits by username only (enabling IP-wide password spraying and targeted account lockout), `forgot=forgot` immediately overwrites a user's password without confirmation and reveals valid usernames, and failed logins reflect the submitted plaintext password back into the HTML form.
   - **Action:**
     - Apply both per-IP and per-(IP, username) rate limits on `/login`.
     - Replace immediate password overwrites with time-limited, single-use reset tokens emailed to the user, and return a uniform response regardless of whether the username exists.
     - Stop passing `form.get("password", "")` back into `render_login()` on `401` responses.
   - **Verification:** Verify failed login HTML does not contain the submitted password, password reset returns identical responses for existing/non-existing accounts, and passwords remain unchanged until reset confirmation.

6. **Isolate remote login tokens and add rate limiting (`cps/remotelogin.py:41-59,76-87,117-155`)**
   - **Problem:** Remote login queries `ub.RemoteAuthToken` without filtering `token_type == 0`, overlapping with Kobo auth tokens (`token_type == 1`). `/remote/login` and `/ajax/verify_token` have no rate limits.
   - **Action:**
     - Add `.filter(ub.RemoteAuthToken.token_type == 0)` to `_load_remote_auth_token()` and `token_verified()`.
     - Apply IP-based rate limits to `/remote/login` and `/ajax/verify_token`.
   - **Verification:** Test that a Kobo token (`token_type == 1`) is rejected by `/verify/<token>` and `/ajax/verify_token`.

7. **Eliminate manual Windows command-line quoting (`cps/subproc_wrapper.py:51-63`)**
   - **Problem:** Manual `"..."` wrapping and `" ".join(command)` on Windows allows argument injection if an argument contains quotes or trailing backslashes.
   - **Action:** Pass `command` directly as a list to `subprocess.Popen(command, shell=False, ...)` on Windows so Python's `subprocess.list2cmdline` escapes arguments safely.
   - **Verification:** Test `process_open` with filenames containing spaces, quotes, and special characters on Windows.

8. **Strengthen CSP, cookie flags, and HTML sanitization (`cps/web.py:91-115`, `cps/__init__.py:88-95`, `cps/clean_html.py:40-60`)**
   - **Action:**
     - Enable `SESSION_COOKIE_SECURE` and `REMEMBER_COOKIE_SECURE` when TLS/HTTPS is configured (via config or reverse proxy `https` scheme).
     - Remove `style` from `ALLOWED_ATTRIBUTES["*"]` in `cps/clean_html.py` (or sanitize CSS properties strictly).
     - Incrementally refactor inline scripts/handlers in templates to remove `'unsafe-inline'` and `'unsafe-eval'` from CSP `default-src` (using per-request nonces).

---

### Phase 3: Low Severity & Hardening

9. **Replace manual JSON template with `jsonify` (`cps/templates/json.txt:25`, `cps/opds.py:455`)**
   - Serialize book metadata using Python's `json.dumps` / Flask's `jsonify` rather than string interpolation in `json.txt`.

10. **Bound upload memory usage and harden temp directories (`cps/__init__.py`, `cps/file_helper.py:47-88`)**
    - Configure a default/adjustable `MAX_CONTENT_LENGTH` on the Flask app.
    - Read only a fixed header slice (e.g., 8192 bytes) for `magic.from_buffer()` instead of loading entire files into memory twice.
    - Create per-instance temp directories using `tempfile.mkdtemp()` with `0o700` permissions rather than a predictable `/tmp/calibre_web/instance_<md5>` path.

11. **Fix `load_user` null-dereference and session validation edge case (`cps/usermanagement.py:154-166`)**
    - Check `if not user: return None` before accessing `user.id`, and reject sessions when neither `session_key` nor `random` is provided.

12. **Validate self-updater zip archive paths (`cps/updater.py:82-92`)**
    - Validate that every `ZipInfo.filename` resolves inside `tmp_dir` before extracting, preventing archive path traversal, and consider verifying release checksums/signatures.

---

## Existing Positive Controls to Preserve
- **XXE protection:** `lxml.etree.XMLParser(resolve_entities=False, no_network=True)` in `cps/epub.py`, `cps/epub_helper.py`, `cps/fb2.py`, and `cps/services/goodreads_support.py`.
- **SSRF protection on cover downloads:** `cw_advocate` with `allow_redirects=False` in `cps/helper.py:845-869`.
- **SQL parameterization & binary allowlisting:** SQLAlchemy ORM/bound parameters across `cps/db.py` and binary name validation in `cps/binary_helper.py`.
