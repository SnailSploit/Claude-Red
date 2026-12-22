---
name: offensive-headers-cookies
description: Security misconfiguration testing for HTTP response headers and cookie attributes — the recon-and-weaponize surface behind "missing security headers." Covers absent or weak Content-Security-Policy, HSTS, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, and Permissions-Policy, and cookie flag weaknesses (missing Secure/HttpOnly/SameSite, over-broad Domain/Path, long-lived session cookies). Explains how each gap enables or amplifies a real attack (XSS via weak CSP, clickjacking via missing frame-ancestors, token theft via missing HttpOnly, CSRF via SameSite=None, MIME-sniff XSS). Use this as the baseline configuration pass on any web target, or when triaging what an injection/clickjacking/CSRF finding can actually achieve. Trigger terms: security headers, missing headers, CSP, HSTS, cookie flags, HttpOnly, SameSite, Secure cookie, misconfiguration.
---

# Offensive Security Headers & Cookie Flags

Security headers and cookie attributes are the cheap, universal controls that decide how far another bug goes. On their own a missing header is usually a low-severity misconfiguration — but it is also the multiplier: a weak CSP turns a reflected value into working XSS, a missing `HttpOnly` turns that XSS into session theft, a missing `frame-ancestors` enables clickjacking, and `SameSite=None` keeps CSRF alive. Treat this as the baseline pass on every target: enumerate the gaps, then tie each to the concrete attack it unlocks rather than dumping a scanner list.

## Quick Workflow

1. **Capture a representative authenticated response** and read the full header block and all `Set-Cookie` lines.
2. **Enumerate header gaps** (CSP, HSTS, X-Content-Type-Options, frame-ancestors/X-Frame-Options, Referrer-Policy, Permissions-Policy).
3. **Enumerate cookie-flag gaps** on session/sensitive cookies (Secure, HttpOnly, SameSite, Domain/Path, Expires).
4. **Map each gap to impact** — what attack does this enable or amplify here?
5. **Chain** with the matching skill (XSS, clickjacking, CSRF, CRLF) to demonstrate real severity.
6. **Record the exact header/cookie string**; the fix is configuration, and the presence/value is the detection key.

## Header Gaps and What They Unlock

| Header | Weak/absent condition | Unlocks / amplifies |
|---|---|---|
| `Content-Security-Policy` | absent, or `unsafe-inline`/`unsafe-eval`/`*`/overly broad | reflected/DOM XSS becomes executable; data exfil |
| `Strict-Transport-Security` | absent or short max-age, no `includeSubDomains` | SSL-strip / downgrade MITM, cookie interception |
| `X-Content-Type-Options` | not `nosniff` | MIME-sniffing XSS (text served as HTML/JS) |
| `X-Frame-Options` / CSP `frame-ancestors` | absent | clickjacking / UI redress |
| `Referrer-Policy` | absent / `unsafe-url` | token/secret leakage in `Referer` to third parties |
| `Permissions-Policy` | absent | over-broad access to camera/mic/geolocation by embedded content |
| `Cache-Control`/`Pragma` | missing on sensitive responses | sensitive data cached (see cache skills) |

Read CSP critically: a present CSP with `unsafe-inline`, `script-src *`, wildcard CDNs, or a reusable `nonce` is often as good as absent. Note `report-only` policies that enforce nothing.

## Cookie-Flag Gaps

Inspect every `Set-Cookie` on session and sensitive cookies:

```
Set-Cookie: session=...; Path=/; Domain=.target.example
                          ^ no Secure  ^ no HttpOnly  ^ no SameSite  ^ over-broad Domain
```

- **Missing `Secure`** → cookie sent over `http`, interceptable; pairs with missing HSTS.
- **Missing `HttpOnly`** → readable by JavaScript → XSS escalates to session theft.
- **`SameSite=None` (or absent on older stacks)** → cross-site requests send the cookie → CSRF stays viable.
- **Over-broad `Domain=.target.example`** → every subdomain (incl. a taken-over one) receives the cookie.
- **Long/又absent `Expires`/`Max-Age` on a session token** → persistent theft window.

## Framework-Specific Sources

Knowing where each header/flag *should* be set tells you why it's missing and how to describe the fix:

- **Express/Node:** `helmet` sets CSP/HSTS/nosniff/frameguard; its absence or a loosened config is the usual gap. Cookies via `express-session`/`cookie` need explicit `secure`, `httpOnly`, `sameSite`.
- **Django:** `SECURE_HSTS_SECONDS`, `SECURE_CONTENT_TYPE_NOSNIFF`, `X_FRAME_OPTIONS`, `CSP_*` (django-csp), and `SESSION_COOKIE_SECURE`/`HTTPONLY`/`SAMESITE` / `CSRF_COOKIE_*`.
- **Rails:** `config.force_ssl` (HSTS), `default_headers` (XFO/nosniff), `secure_headers` gem for CSP; session store `secure`/`httponly`/`same_site`.
- **Spring Security:** header defaults (XFO, HSTS, nosniff) that get disabled by custom config; `Content-Security-Policy` and `server.servlet.session.cookie.*`.
- **Nginx/Apache:** `add_header` / `Header set` for headers; cookie flags usually come from the app, sometimes rewritten by `proxy_cookie_flags`.

## Worked Example

Target: an authenticated app home page.

Pull the headers and cookie on one representative response:

```http
GET /dashboard HTTP/1.1
Host: target.example
Cookie: session=<valid>
```
```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Set-Cookie: session=9f2a...; Path=/; Domain=.target.example
X-Powered-By: Express
```

Read what is present versus what should be: no `Content-Security-Policy`, no `Strict-Transport-Security`, no `X-Content-Type-Options: nosniff`, no `X-Frame-Options`/`frame-ancestors`, and a session cookie missing `Secure`, `HttpOnly`, and `SameSite` with an over-broad `Domain=.target.example`. Each is an independent review item; the chain to call out here:

- Missing CSP + reflected input anywhere → escalate with `offensive-xss`.
- Missing `frame-ancestors`/XFO → `offensive-clickjacking` on a state-changing page.
- Missing `HttpOnly` → any XSS becomes session theft.
- `Domain=.target.example` → a taken-over subdomain (`offensive-subdomain-takeover`) receives the session cookie.

Capture the raw response block as the evidence; severity is assigned when chained to a confirmed bug.

## Detection / Defender View

This whole surface is response-header inspection — the natural home of a passive detector, and it is pure configuration, so false positives are low.

**Response-side markers (review-tier, effects only):**
- Absence of `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy` on HTML responses.
- CSP values containing `unsafe-inline`, `unsafe-eval`, `*`, or broad wildcards; `Content-Security-Policy-Report-Only` used where enforcement is expected.
- `Set-Cookie` for a session/auth cookie lacking `Secure`, `HttpOnly`, or `SameSite`; `Domain` set to the parent domain; no expiry bound where one is expected.

Each is an independent low/medium review item; severity rises when chained with a confirmed injection, framing, or CSRF finding. (A passive engine flags presence/absence; it does not auto-confirm exploitability.)

**Defender fix:** ship a strict CSP (nonce/hash-based, no `unsafe-inline`), `HSTS` with a long max-age + `includeSubDomains` + preload, `nosniff`, `frame-ancestors 'none'|'self'`, a conservative `Referrer-Policy`, and set session cookies `Secure; HttpOnly; SameSite=Lax|Strict` with the narrowest Domain/Path.

## Engagement Cheatsheet

| Gap | Check | Chain with |
|---|---|---|
| CSP weak/absent | header + `unsafe-*` | offensive-xss |
| frame-ancestors absent | XFO/CSP | offensive-clickjacking |
| HttpOnly missing | Set-Cookie | offensive-xss → theft |
| SameSite None/absent | Set-Cookie | CSRF |
| Secure missing | Set-Cookie + no HSTS | MITM |
| nosniff missing | header | MIME-sniff XSS |
| Domain over-broad | Set-Cookie | offensive-subdomain-takeover |

## Key References

- OWASP Secure Headers Project; OWASP WSTG — testing for security headers, cookie attributes, and HSTS.
- MDN Web Docs — `Set-Cookie`, CSP, HSTS, `SameSite`.
- RFC 6797 (HSTS), RFC 6265bis (cookies / SameSite).
- CWE-693 (Protection Mechanism Failure), CWE-614 (Secure attribute), CWE-1004 (HttpOnly), CWE-1275 (SameSite).

---
*Contributed by [Nullifidian](https://github.com/Nullifidian).*
