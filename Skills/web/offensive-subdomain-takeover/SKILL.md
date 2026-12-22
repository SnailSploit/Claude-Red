---
name: offensive-subdomain-takeover
description: Subdomain takeover testing — finding dangling DNS records (CNAME, A/AAAA, NS) that point to de-provisioned third-party services an attacker can re-register to serve content on the victim's subdomain. Covers enumeration of subdomains and their DNS targets, fingerprinting claimable services (cloud storage buckets, pages/app platforms, CDNs, SaaS, Heroku/Azure/GitHub Pages style endpoints) by their unclaimed-service response signatures, confirming claimability, and impact (phishing on a trusted name, cookie scoping, OAuth/SSO redirect abuse, CSP bypass). Use this when you have an in-scope apex domain and want to sweep its subdomains, or when a subdomain returns a provider "not found / no such bucket" page. Trigger terms: subdomain takeover, dangling DNS, dangling CNAME, NS takeover, claimable service, can-i-take-over.
---

# Offensive Subdomain Takeover

A subdomain takeover happens when a DNS record still points to a third-party service that the organization no longer owns — a `CNAME` to a deleted cloud bucket, a removed Pages site, an expired SaaS tenant. Because the name resolves but the target is unclaimed, an attacker who re-registers that resource at the provider serves their own content from `app.victim.example`. The subdomain inherits the parent's trust: valid-looking phishing, cookies scoped to `*.victim.example`, OAuth/SSO redirect allowlists, and CSP `*.victim.example` entries all become abusable. It is a DNS hygiene failure, and it is found by matching a dangling record to a provider's "unclaimed" fingerprint.

## Quick Workflow

1. **Enumerate subdomains** (passive sources + brute) for the in-scope apex.
2. **Resolve each** and capture the record type and target (`CNAME`/`A`/`AAAA`/`NS`), flagging ones pointing at third-party providers.
3. **Fingerprint** the HTTP(S) response for an unclaimed-service signature (below).
4. **Confirm claimability** by checking the provider: does the target resource exist / can it be registered?
5. **Prove impact safely** — claim the resource (where authorized) and serve a benign marker, or document the fingerprint + provider claim path without hijacking.
6. **Record the subdomain → dangling target → provider**; removing/repointing the DNS record is the fix.

## Enumeration and Resolution

```bash
# Passive + active subdomain discovery (use your enumeration skill/tooling of choice)
# then resolve and keep the CNAME/A/NS target for each name
dig +short CNAME app.victim.example
dig +short app.victim.example A
dig +short victim.example NS
```

The interesting records are the ones whose target is a provider domain (storage/app/CDN/SaaS), not the org's own infrastructure. `NXDOMAIN` on the *target* of a live `CNAME`, or an `A` record pointing to a released cloud IP, are classic dangles.

## Fingerprinting Unclaimed Services

Request the subdomain and match the body/status to a known provider "nothing here / not found" page. Generic signatures (not provider-specific claims):

- Object/bucket storage: `NoSuchBucket`, `The specified bucket does not exist`, `BucketNotFound`.
- Static site / app platforms: `There isn't a GitHub Pages site here`, `No such app`, `Project not found`, `The requested URL was not found`, "`404` served by a named provider edge".
- SaaS tenants: provider-branded "domain is not configured / no account / trial expired" pages.
- The combination that matters: **a live DNS record** + a provider-served **"this resource is unclaimed"** response.

Use the community matrix of claimable services and their exact fingerprints to decide whether a given signature is actually takeover-able (some 404s are not).

## Confirming and Impact

Confirm the target is registerable at the provider (the resource name is free). Where authorized, claim it and serve a unique benign token (e.g. a random string at `/takeover-poc.txt`) to prove control — never host real phishing or malware. Impact to document:

- **Trusted-name phishing / content injection** on `*.victim.example`.
- **Cookie theft/fixation** if cookies are scoped to the parent domain.
- **OAuth/SSO redirect abuse** when the subdomain is in an allowlist.
- **CSP bypass** if the policy trusts `*.victim.example`.
- **NS takeover** (claiming a delegated nameserver) escalates to controlling the entire zone — highest severity.

## Provider-Specific Fingerprints

"Sink" here is a provider that lets anyone claim an unused resource name a dangling record still points at. Common claimable services and their unclaimed-response fingerprints (always confirm against the live claimable-services matrix, since providers add validation over time):

- **Cloud object storage (S3-style):** `CNAME`/website endpoint → `NoSuchBucket` / `The specified bucket does not exist`.
- **GitHub Pages:** `CNAME` to `*.github.io` → `There isn't a GitHub Pages site here.` (404).
- **Heroku:** `CNAME` to `*.herokuapp.com` → `No such app` / default Heroku error page.
- **Static/app platforms (Netlify, Vercel, Surge, Fastly, Pantheon, etc.):** provider "not found / no site configured" page under the dangling name.
- **SaaS tenants (helpdesk, status pages, form/landing tools):** provider-branded "domain not configured / no account / trial expired."
- **Azure (App Service, Traffic Manager, CloudApp):** `CNAME` to `*.azurewebsites.net`/`*.trafficmanager.net` with the resource removed.

The pattern that matters is always: a **live DNS record** whose **target is unclaimed** at a provider you can register with.

## Worked Example

Target in scope: `assets.target.example`.

Resolve the record and its target:

```bash
dig +short CNAME assets.target.example
# bucket-prod-assets.s3-website-us-east-1.amazonaws.example.

dig +short assets.target.example
# (empty / NXDOMAIN on the bucket endpoint)
```

The `CNAME` is live but the bucket endpoint no longer resolves to a bucket. Fetch over HTTP to fingerprint:

```http
GET / HTTP/1.1
Host: assets.target.example
```
```http
HTTP/1.1 404 Not Found
Content-Type: application/xml

<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>
```

`NoSuchBucket` under an in-scope name with a live `CNAME` is a takeover lead. Confirm claimability by checking the bucket name is free at the provider. Where authorized, claim it and serve a unique benign marker to prove control:

```http
GET /takeover-poc.txt HTTP/1.1
Host: assets.target.example
```
```http
HTTP/1.1 200 OK

poc-<random-token>  (served from attacker-claimed resource)
```

Never host phishing/malware; a single benign token file is sufficient proof. Record the subdomain, the dangling target, the provider, and the fingerprint.

## Detection / Defender View

The HTTP signature is passively detectable once the dangling record is resolved.

**Signal (review-tier, effects only):**
- An in-scope subdomain whose HTTP response matches an unclaimed-service fingerprint (`NoSuchBucket`, "no such app", provider "not found" pages) — a lead for human verification of claimability, never an auto-confirmed takeover.
- A `CNAME` to a third-party provider whose target returns `NXDOMAIN` / unclaimed status.
- CSP/`Set-Cookie`/OAuth config referencing `*.victim.example` subdomains (widens blast radius; context, not a finding).

**Defender fix:** remove or repoint DNS records when de-provisioning a service, claim-and-hold critical names, monitor for dangling CNAMEs continuously, scope cookies and CSP as narrowly as possible, and require subdomains in OAuth allowlists to be actively owned.

## Engagement Cheatsheet

| Step | Action | Tell |
|---|---|---|
| Enumerate | subdomains for apex | wide list |
| Resolve | `dig CNAME/A/NS` | third-party target |
| Dangle check | resolve the target | NXDOMAIN / released IP |
| Fingerprint | fetch subdomain | `NoSuchBucket` / "no app" |
| Classify | provider matrix | claimable? |
| PoC (authorized) | claim + benign token | `/takeover-poc.txt` |
| NS takeover | claimable delegated NS | full-zone control |

## Key References

- EdOverflow et al., "Can I take over XYZ?" — the canonical matrix of claimable services and fingerprints.
- Frans Rosén / Detectify research on subdomain takeover; OWASP WSTG — Test for Subdomain Takeover.
- Microsoft/Cloud provider guidance on dangling DNS and subdomain takeover prevention.
- CWE-350 (Reliance on Reverse DNS Resolution) / general DNS misconfiguration; tracked as a configuration/hygiene weakness.

---
*Contributed by [Nullifidian](https://github.com/Nullifidian).*
