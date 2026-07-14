---
name: subdomain-recon
description: Perform authorized attack-surface reconnaissance for a domain. Use when the user wants to discover subdomains, resolve DNS, probe live HTTP/HTTPS hosts, screenshot them, fingerprint technologies, assess risk, monitor for new assets over time, and produce a dashboard and executive summary. Enumeration, resolution, probing, and reporting are handled by bundled scripts; Kiro drives scope confirmation, AI risk analysis, and the written summary. Only for domains the user owns or is explicitly authorized to test; never exploit, never scan without confirmation.
---

# Subdomain Recon

Authorized attack-surface reconnaissance. This skill discovers and qualifies the
public HTTP/HTTPS footprint of a domain, then produces an evidence-backed report.
It performs discovery and fingerprinting only — it never exploits, brute-forces
credentials, or attacks a target.

## Authorized use only — mandatory first step

Before running anything, you MUST confirm scope with the user:

> "Recon should only run against domains you own or are explicitly authorized to
> test (your own infrastructure, or an in-scope bug bounty / signed engagement).
> Do you confirm you are authorized to assess `<domain>`?"

- Do not proceed until the user confirms in the affirmative.
- If the user cannot confirm ownership or authorization, stop and explain why.
- The orchestrator enforces this too: it refuses to run without `--i-am-authorized`
  (or `RECON_AUTHORIZED=1`). Only pass that flag after the user has confirmed.
- Treat requests to scan third parties without authorization as out of scope and decline.

## Command interface

Interpret these user phrasings:

- `/recon <domain>` → standard scan (passive enumeration + native probing).
- `/recon --deep <domain>` → add active enumeration (amass active). Slower, noisier.
- `/recon --monitor <domain>` → run a scan, then diff against the previous snapshot
  and notify via webhook if configured.
- `/recon --report <domain>` → regenerate the HTML dashboard and summary from the
  latest results without re-scanning.

## Workflow

Scripts live in `scripts/` next to this file. Use `python3`. All output goes to a
per-target workspace at `recon/<domain>/`.

1. **Validate scope.** Confirm authorization with the user (see above).
2. **Run the pipeline.** After confirmation:
   ```bash
   python3 scripts/recon.py <domain> --i-am-authorized
   # add --deep for active enumeration
   ```
   This performs passive enumeration (subfinder, assetfinder, amass, crt.sh),
   optional active enumeration, dedupe, DNS resolution (dnsx or native), HTTP/HTTPS
   probing (ProjectDiscovery httpx or native), screenshots (gowitness if present),
   technology detection, and heuristic risk tagging. It writes `results.json`,
   `hosts.csv`, and the intermediate `*.txt`/`*.json` artifacts.
3. **Missing tools are fine.** The orchestrator falls back to native crt.sh +
   socket resolution + urllib probing when the CLI tools are absent. If key tools
   are missing, mention it and point the user to `references/toolchain-setup.md`
   so they can install the full toolchain for deeper coverage.
4. **Generate the report.**
   ```bash
   python3 scripts/generate_report.py recon/<domain>
   ```
   This writes `report.html` (dashboard) and a heuristic `summary.md`.
5. **Do the AI risk analysis (your job).** Read `recon/<domain>/results.json` and,
   using `references/risk-framework.md`, review the tagged hosts. For each notable
   host explain what it is, why it matters, and a concrete recommendation. Correct
   or refine the heuristic tags where the evidence warrants it.
6. **Write the executive summary.** Overwrite `recon/<domain>/summary.md` with a
   concise narrative following `references/report-artifact.md`: totals, how many
   resolved and are live, counts of login/admin/dev exposures, the highest-priority
   hosts, and prioritized recommendations. Quantify, don't just list.
7. **For monitoring / notifications** (when asked, or in `--monitor`):
   ```bash
   python3 scripts/notify.py monitor recon/<domain>
   ```
   Reports new/removed subdomains vs the last snapshot and posts to Slack/Discord if
   `RECON_SLACK_WEBHOOK` or `RECON_DISCORD_WEBHOOK` is set (dry-run otherwise).
8. **Return links.** Give the user clickable absolute paths to `report.html` and
   `summary.md`, plus a short spoken summary of the top findings.

## Output workspace

```
recon/<domain>/
├── passive.txt          # passive enumeration candidates
├── active.txt           # active enumeration candidates (--deep)
├── subdomains.txt       # deduped union
├── dns.json             # host -> resolved IPs
├── alive.txt            # live HTTP/HTTPS URLs
├── technologies.json    # technology -> count
├── hosts.csv            # flat table for spreadsheets
├── results.json         # full structured results (source of truth)
├── screenshots/         # gowitness images (if installed)
├── report.html          # dashboard
└── summary.md           # executive summary (you write the final version)
```

## Boundaries

- Discovery and fingerprinting only. Do NOT run exploitation, credential attacks,
  or denial-of-service. Port scanning (`naabu`) and vulnerability scanning
  (`nuclei`) are future modules and are not invoked by this skill.
- Do not enrich with private personal data or attempt to bypass access controls.
- Risk tags are heuristic indicators, not confirmed vulnerabilities. Say so.
- Respect rate and scope: one apex domain per run.

## Modes

- `standard`: passive enumeration + probing (default).
- `deep`: adds active enumeration; slower and noisier on the network.
- `monitor`: scan + snapshot diff + optional webhook notification.
- `report`: regenerate report/summary from existing results only.
