# Toolchain Setup

The skill runs with **zero external tools** using native fallbacks (crt.sh for
passive discovery, Python socket resolution, and a urllib HTTP prober). Installing
the real toolchain greatly improves coverage, speed, and evidence quality.

## Recommended tools

| Purpose | Tool | Notes |
|---------|------|-------|
| Passive enumeration | `subfinder` | ProjectDiscovery, many sources |
| Passive enumeration | `assetfinder` | tomnomnom |
| Passive + active enum | `amass` | OWASP; `-passive` and `-active` |
| DNS resolution | `dnsx` | ProjectDiscovery, fast bulk resolver |
| HTTP probing + tech | `httpx` | **ProjectDiscovery** httpx (see note) |
| Screenshots | `gowitness` | headless-chrome screenshots |
| Port scan (future) | `naabu` | not wired in yet |
| Vuln scan (future) | `nuclei` | not wired in yet |

## Install

Most tools are Go binaries:

```bash
# ProjectDiscovery tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Others
go install github.com/tomnomnom/assetfinder@latest
go install github.com/sensepost/gowitness@latest

# amass (Homebrew on macOS)
brew install amass
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`.

## Important: the `httpx` name collision

There are **two** different tools named `httpx`:

- **ProjectDiscovery `httpx`** — the recon HTTP prober this skill wants.
- **Python `httpx`** — an HTTP client library that also installs an `httpx` CLI.

If the Python one is first on your `PATH`, the ProjectDiscovery features are
unavailable. `recon.py` detects this by inspecting the tool's help output and
**automatically falls back to its native prober** rather than misusing the Python
client. To use ProjectDiscovery httpx, make sure its binary resolves first (for
example by ordering `$(go env GOPATH)/bin` ahead of the Python bin directory), or
verify with `httpx -version` that you have the ProjectDiscovery build.

## Verify

```bash
for t in subfinder assetfinder amass dnsx httpx gowitness; do
  command -v "$t" >/dev/null 2>&1 && echo "$t: ok" || echo "$t: missing"
done
```

`recon.py` records which tools it detected in `results.json` under `tools`, and the
report shows them as badges.

## amass runtime

amass passive/active enumeration can be slow. `recon.py` caps it (passive ~2 min,
active ~5 min) and continues with whatever it returns. To skip amass entirely (for
example when you only want fast passive sources), set:

```bash
export RECON_SKIP_AMASS=1
```

## Environments with TLS interception

On networks that intercept TLS (corporate proxy / self-signed root), the crt.sh
lookup retries with certificate verification disabled automatically, so passive
discovery still works. All other verification behavior is unchanged.
