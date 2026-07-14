# Report & Executive Summary

Two artifacts are produced per run in `recon/<domain>/`:

- `report.html` — a standalone dashboard (overview stats, technology distribution,
  live-host table with risk/tags, screenshot links). Built by `generate_report.py`;
  do not hand-edit.
- `summary.md` — the executive summary. `generate_report.py` writes a heuristic
  fallback; **Kiro should overwrite it** with a higher-quality narrative.

## Executive summary structure

Write for a busy stakeholder. Lead with numbers and the highest-priority findings.

1. **Headline** — one or two sentences quantifying the footprint.
   > We identified 214 unique subdomains, of which 182 resolved and 96 respond over
   > HTTP/HTTPS. Twenty-one expose login interfaces, six host administrative portals,
   > and three development environments are publicly reachable.
2. **Priority findings** — bullet the HIGH/MEDIUM items with host and one-line why.
3. **Recommended immediate review** — the specific hosts to act on first.
4. **Technology & exposure notes** — notable stacks, stale software, patterns.
5. **Recommendations** — concrete, prioritized (VPN/allowlist, MFA, decommission
   stale DNS, confirm ownership of unexpected hosts).
6. **Limitations** — heuristic tags, no exploitation performed, point-in-time.

## Tone and rules

- Quantify; avoid vague statements like "found many subdomains."
- Distinguish confirmed facts (status codes, resolved IPs) from indicators (tags).
- Never overstate: these are exposure findings, not proven vulnerabilities.
- Keep it authorized-use framed and confidential.
- Return clickable absolute paths to `report.html` and `summary.md` in the final
  response so the user can open them directly from Kiro.
