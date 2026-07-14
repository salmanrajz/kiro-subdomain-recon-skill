# Risk Analysis Framework

Use this to review `results.json` and turn raw hosts into a prioritized, defensible
assessment. The orchestrator applies heuristic tags and a first-pass risk rating;
your job is to validate, refine, and explain them.

## Heuristic tags (set by recon.py)

- `admin-panel` — host/URL/title matches admin, dashboard, portal, cpanel,
  phpmyadmin, wp-admin, jenkins, grafana, kibana, console, etc.
- `login-page` — matches login, signin, sso, auth, account, session.
- `dev-environment` — hostname contains dev, staging, test, uat, qa, beta, sandbox,
  preprod, demo, internal.

## Risk ratings

| Rating | Trigger | Rationale |
|--------|---------|-----------|
| HIGH | live `admin-panel`, or live `dev-environment` | Sensitive interface / non-production system publicly reachable |
| MEDIUM | live `login-page` | Authentication surface exposed to the internet |
| LOW | any other live host | Contributes to attack surface |
| INFO | resolved but not serving 2xx/3xx | Lower immediate concern |

`risk_score` = 10·HIGH + 4·MEDIUM + 1·LOW, a rough comparative indicator over time.

## How to analyze (Kiro)

For each notable host, produce: **what it is**, **why it matters**, **recommendation**.

Example:

> `admin.example.com` — Laravel application serving a login page (HTTP 200).
> Risk: HIGH. An administrative interface is directly reachable from the internet.
> Recommendation: restrict to VPN / IP allowlist, enforce MFA, and confirm it is a
> maintained asset.

Prioritize:

1. Administrative interfaces reachable without network restriction.
2. Development/staging/UAT hosts exposed publicly (often weaker controls, real data).
3. Login portals lacking MFA or rate limiting.
4. Unexpected technologies or end-of-life software in banners/titles.
5. Hosts that resolve but were not expected to exist (possible shadow IT / stale DNS).

## Caveats to state in every report

- Tags are pattern-based indicators, not confirmed vulnerabilities.
- Titles/banners can be stale, spoofed, or generic; verify before escalating.
- Absence of a tag is not proof of safety.
- No exploitation was performed; findings describe exposure, not confirmed compromise.
