# Scope & Authorization Policy

This skill is for **authorized, defensive** security assessment only. It exists to
help teams understand and reduce their own attack surface, and to support in-scope
bug bounty or contracted penetration-testing work.

## Before every scan

Confirm at least one of the following is true for the target domain:

- The user owns the domain or the organization that owns it.
- The domain is in scope for a published bug bounty program the user participates in.
- The user has a signed engagement / written authorization to test it.

If none apply, **do not scan**. Explain that unauthorized scanning of third-party
infrastructure may be unlawful and is out of scope for this skill.

## Enforcement

- `recon.py` refuses to run without `--i-am-authorized` or `RECON_AUTHORIZED=1`.
- Kiro must ask the user to confirm authorization before passing that flag.
- One apex domain per run. Do not accept lists of unrelated third-party domains.

## What this skill does NOT do

- No exploitation, credential attacks, or denial-of-service.
- No attempts to bypass authentication or access controls.
- No collection of private personal data.
- Port and vulnerability scanning are intentionally not wired in.

## Responsible operation

- Passive sources (crt.sh, subfinder) are low impact. Active enumeration (`--deep`)
  and probing generate traffic to the target — only run against authorized assets.
- Keep findings confidential and share only with authorized stakeholders.
- Risk ratings are heuristic; validate before acting or reporting externally.
