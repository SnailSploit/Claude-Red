---
name: offensive-cache-poisoning
description: Web cache poisoning and web cache deception testing. Covers unkeyed-input poisoning (unkeyed headers like X-Forwarded-Host, X-Forwarded-Scheme, and query params that influence a cached response), cache-key probing to find what is and is not keyed, fat GET and parameter cloaking, cache-key normalization quirks, chaining unkeyed input into stored XSS/redirect/DoS served to every visitor, and web cache deception (tricking a cache into storing authenticated responses under a static-looking path). Use this when a CDN or reverse proxy (Varnish, Cloudflare-style, Akamai-style, Fastly) sits in front of the app, when responses carry cache headers (X-Cache, Age, CF-Cache-Status), or when path/extension handling looks loose. Trigger terms: web cache poisoning, cache deception, unkeyed input, cache key, X-Forwarded-Host poisoning, CDN cache attack.
---

# Offensive Web Cache Poisoning & Deception

Caches store a response under a **cache key** (usually method + host + path + some headers) and replay it to later visitors. Two attack classes follow. **Cache poisoning:** you get a harmful response cached under a key that victims will request, so one request damages everyone — the trick is finding input the app reflects but the cache does **not** include in its key ("unkeyed input"). **Cache deception:** you trick the cache into storing a victim's *authenticated* response under a static-looking URL you can then fetch. Both depend on the gap between how the app behaves and how the cache keys/decides cacheability.

## Quick Workflow

1. **Map the cache.** Identify the CDN/proxy and read cache headers (`X-Cache`, `Age`, `CF-Cache-Status`, `Cache-Control`, `Vary`). A `hit`/`miss`/`Age` that increments proves caching.
2. **Find unkeyed input.** Add headers/params, resend, and see whether a reflected value persists across a cached `hit` for a clean request.
3. **Confirm the key.** Vary one thing at a time; what changes the response but not the key is poisonable.
4. **Weaponize** the unkeyed input into XSS/redirect/DoS and get it cached.
5. **Separately test deception** — append static-looking suffixes to authenticated pages and check for caching.
6. **Use a unique cache-buster** on every probe so you never poison production; document the exact key and unkeyed input.

## Finding Unkeyed Input (Poisoning)

Add a cache-buster query param (`?cb=RANDOM`) so each probe gets its own key, then test headers that frameworks reflect but caches usually ignore:

```http
GET /?cb=aaa HTTP/1.1
Host: target.example
X-Forwarded-Host: evil.example
X-Forwarded-Scheme: nothttps
X-Host: evil.example
X-Forwarded-Server: evil.example
```

If `evil.example` appears in the response (an absolute URL, a redirect, a `<link>`/`<script>` src, an Open Graph tag) and persists when you resend **without** the header (served from cache), the header is unkeyed and poisonable. Common impactful reflections:

- `X-Forwarded-Host` → absolute resource URLs / imports → **XSS or script hijack** for every cached visitor.
- `X-Forwarded-Scheme`/`X-Forwarded-Proto` → redirect to `http://` or to an attacker host → **cached open redirect**.
- Reflected unkeyed query params or a "fat GET" (body on a GET that the app reads but the cache ignores).

Confirm the poison lands for a *clean* request (no attacker header) = other users are affected.

## Cache-Key Quirks and Cloaking

- **Parameter cloaking:** the cache and app disagree on parsing (`?x=1;y=2`, duplicate params, `?utm_*` stripped by the cache but read by the app) — smuggle an unkeyed, app-visible value.
- **Normalization:** the cache may normalize case, trailing slashes, or decode differently than the origin; a path that is one key to the cache but another resource to the origin can be poisoned.
- **Vary:** a missing or over-broad `Vary` widens what you can poison.

## Web Cache Deception

Caches often store responses whose path "looks static" (ends in `.css`, `.js`, `.jpg`) regardless of the actual content type. Append such a suffix to an authenticated, dynamic page:

```
https://target.example/account/profile            → private, not cached
https://target.example/account/profile/evil.css    → app still serves profile; cache stores it as "static"
https://target.example/account/profile%0a.css
https://target.example/account/profile;evil.js
```

If the origin ignores the extra segment and returns the victim's private page, and the cache stores it, you (unauthenticated) fetch `/account/profile/evil.css` and read their data. Test path-parameter, path-traversal, and encoded-delimiter variants; the exact trick depends on origin routing vs cache rules.

## Framework-Specific Sinks

Two halves have to line up: an app that **reflects** a request field, and a cache that **doesn't key** on it.

- **App-side reflection of routing headers:** Rails `url_for`/`request.host` and absolute `*_url` helpers, Flask/Werkzeug `request.host`/`url_root`, Symfony when `trusted_hosts` is unset, and any app trusting `X-Forwarded-Host`/`X-Forwarded-Proto` to build absolute links, canonical tags, or redirects.
- **Cache / CDN key config:** Varnish `vcl_hash` (what gets hashed), Cloudflare "Cache Rules"/Page Rules and the default key (ignores most headers), Fastly `hash_data`, Akamai cache keys. Anything the origin reads but the key omits is poisonable.
- **Cacheability:** responses marked `Cache-Control: public`, long `s-maxage`, or cached-by-extension rules are the storable targets; a missing or over-broad `Vary` widens the blast radius.

## Worked Example

Target: a site behind a CDN where the home page builds its canonical/redirect host from `X-Forwarded-Host`, and the CDN does not key on that header.

Probe with a cache-buster so you never poison the real key, injecting an attacker host:

```http
GET /?cb=8f21 HTTP/1.1
Host: target.example
X-Forwarded-Host: evil.example
```
```http
HTTP/1.1 302 Found
Location: https://evil.example/
X-Cache: miss
Cache-Control: public, max-age=60
```

The origin reflected `evil.example` into `Location`, and the response is cacheable. Resend the **same key** without the header; if the poisoned redirect is served from cache, every visitor to `/?cb=8f21` is affected:

```http
GET /?cb=8f21 HTTP/1.1
Host: target.example
```
```http
HTTP/1.1 302 Found
Location: https://evil.example/
X-Cache: hit
Age: 12
```

`X-Cache: hit` with the attacker `Location` for a clean request proves the header is unkeyed and the redirect is poisoned for all cache consumers of that key. For a real finding you would target a keyed path (not a throwaway buster) — do that only with explicit authorization and a short TTL, and document the key + unkeyed header.

## Detection / Defender View

Cache behavior is visible in headers, and the poisoning inputs are specific.

**Request-side markers (probe signal):**
- Requests injecting routing/override headers that commonly go unkeyed: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Host`, `X-Forwarded-Server`, `X-Original-URL` with off-site values.
- Static-looking suffixes appended to dynamic/authenticated paths (`/account.../*.css|js|jpg`, encoded delimiters `;`, `%0a`, `%2e`).

**Response-side markers (review-tier, effects only):**
- A reflected attacker value (host/scheme) appearing in a response that also carries cache-hit indicators (`X-Cache: hit`, non-zero/incrementing `Age`, `CF-Cache-Status: HIT`) — the signature of a poisoned, shared response.
- An authenticated/private body returned with cache-storable headers under a static-looking path (deception).
- Missing/weak `Vary` or `Cache-Control: public` on responses that reflect request-derived values.

**Defender fix:** include every request field the origin reflects in the cache key (or strip it before the origin), set correct `Cache-Control`/`Vary`, never cache based on extension alone (key on content type / `Cache-Control`), and don't let the origin trust `X-Forwarded-*` from clients.

## Engagement Cheatsheet

| Goal | Technique | Signal |
|---|---|---|
| Prove caching | resend, read `X-Cache`/`Age` | hit + rising Age |
| Isolate probes | `?cb=RANDOM` per request | own key, safe |
| Unkeyed header | `X-Forwarded-Host: evil` | reflected + cached clean |
| Cached redirect | `X-Forwarded-Scheme: nothttps` | 301/302 to attacker |
| Param cloaking | `?utm=...;real=...` | app-visible, cache-blind |
| Deception | `/profile/evil.css` | private body cached |

## Key References

- James Kettle (PortSwigger), "Practical Web Cache Poisoning" (2018) and "Web Cache Entanglement" (2020).
- Omer Gil, "Web Cache Deception Attack" (original research).
- OWASP WSTG — caching and Web Cache Deception guidance; PortSwigger Web Security Academy — web cache poisoning / deception.
- CWE-525 (Information Exposure Through Browser Caching) and CWE-349 (Acceptance of Extraneous Untrusted Data With Trusted Data).

---
*Contributed by [Nullifidian](https://github.com/Nullifidian).*
