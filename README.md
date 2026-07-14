# Kiro Subdomain Recon Skill

A Kiro skill for **authorized** attack-surface reconnaissance. Give it a domain you
own or are permitted to test, and Kiro discovers subdomains, resolves DNS, probes
live HTTP/HTTPS hosts, screenshots them, fingerprints technologies, applies risk
tags, and produces an HTML dashboard plus an AI-written executive summary.

It performs **discovery and fingerprinting only** — no exploitation, no credential
attacks, no denial-of-service.

## Authorized use only

Only scan domains you own or are explicitly authorized to test (your own
infrastructure, or an in-scope bug bounty / signed engagement). The skill asks you
to confirm authorization before every scan, and the orchestrator refuses to run
without an explicit `--i-am-authorized` flag. See
`subdomain-recon/references/scope-policy.md`.

## What it does

- Passive enumeration: `subfinder`, `assetfinder`, `amass`, and `crt.sh`
- Active enumeration (`--deep`): `amass` active
- Deduplication and DNS resolution (`dnsx`, native socket fallback)
- HTTP/HTTPS probing + technology detection (ProjectDiscovery `httpx`, native fallback)
- Screenshots of live hosts (`gowitness`, if installed)
- Heuristic risk tagging (admin panels, login pages, dev environments)
- Per-target project workspace with CSV/JSON exports
- HTML dashboard and executive summary
- Monitoring diffs (new/removed subdomains) with Slack/Discord notifications

**Works with zero tools installed** via native fallbacks, and upgrades automatically
when the real toolchain is present. See `subdomain-recon/references/toolchain-setup.md`.

## Installation

```bash
npx --yes kiro-subdomain-recon-skill@latest
```

Installs to:

```text
~/.kiro/skills/subdomain-recon
```

Restart Kiro after installation.

## Usage

Standard scan:

```text
Use the subdomain-recon skill to scan example.com. I confirm I am authorized to test it.
```

Command-style phrasings the skill understands:

```text
/recon example.com            # passive enumeration + probing
/recon --deep example.com     # add active enumeration (slower, noisier)
/recon --monitor example.com  # scan, diff vs last run, notify if changed
/recon --report example.com   # rebuild report/summary from existing results
```

## Output

Each scan creates its own workspace:

```text
recon/
└── example.com/
    ├── passive.txt
    ├── active.txt
    ├── subdomains.txt
    ├── dns.json
    ├── alive.txt
    ├── technologies.json
    ├── hosts.csv
    ├── results.json
    ├── screenshots/
    ├── report.html
    └── summary.md
```

## Notifications & monitoring

Set a webhook to receive change alerts (otherwise notifications run in dry-run mode):

```bash
export RECON_SLACK_WEBHOOK="https://hooks.slack.com/services/..."
# or
export RECON_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
```

Then re-scan periodically with `/recon --monitor <domain>`; new subdomains and
interesting findings are posted automatically.

## Running the scripts directly

```bash
python3 subdomain-recon/scripts/recon.py example.com --i-am-authorized
python3 subdomain-recon/scripts/generate_report.py recon/example.com
python3 subdomain-recon/scripts/notify.py monitor recon/example.com
```

## Manual installation

```bash
git clone https://github.com/salmanrajz/kiro-subdomain-recon-skill.git
mkdir -p ~/.kiro/skills
cp -R kiro-subdomain-recon-skill/subdomain-recon ~/.kiro/skills/subdomain-recon
```

Restart Kiro after installation.

## Roadmap

Future modules (not yet wired in): port scanning (`naabu`), vulnerability scanning
(`nuclei`), directory brute-forcing, JS endpoint extraction, secret finding, cloud
asset discovery, WHOIS/ASN mapping, and SSL scanning — evolving toward a full
authorized attack-surface management suite.

## License

MIT
