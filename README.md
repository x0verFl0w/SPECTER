<div align="center">

# SPECTER

**Systematic Penetration Engine for Contextual Threat Exploitation & Reconnaissance**

*Autonomous AI-powered red team agent — local-first, cost-efficient, operator-grade*

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)](https://python.org)
[![Claude](https://img.shields.io/badge/Claude-Sonnet%204.6-orange?style=flat-square)](https://anthropic.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.0-red?style=flat-square)]()

> **For authorized penetration testing and security research only.**

</div>

---

## Overview

SPECTER is a fully autonomous red team agent that combines a local reconnaissance pipeline with Claude AI's decision engine. All recon runs **before** the first API call — subfinder, amass, dnsx, httpx, nuclei, ffuf, wpscan, gowitness, Shodan OSINT, and 15 Google dork templates are executed and compiled into a single intelligence briefing. Claude then receives the complete picture in one call and drives the exploitation loop: chaining vulnerabilities, writing custom exploit scripts, pivoting, and generating a final HTML report.

**~$2–$4 per engagement.** One briefing call replaces 60+ individual API calls.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   PHASE 1: LOCAL RECON                  │
│                    (Zero API Cost)                      │
│                                                         │
│  [0] dnsx + httpx   → validate provided targets        │
│  [1] subfinder      → subdomain enum (parallel)        │
│      amass          → passive DNS enumeration          │
│      crt.sh         → certificate transparency logs    │
│  [2] dnsx + httpx   → validate all discovered subs     │
│  [3] whatweb        → tech fingerprint + WAF detect    │
│  [4] ffuf           → directory & file discovery       │
│  [5] nuclei         → CVE & misconfiguration scan      │
│  [6] wpscan         → WordPress audit                  │
│  [7] gowitness      → visual screenshots               │
│  [8] Shodan API     → OSINT: ports, CVEs, banners      │
│  [9] Google dorks   → 15 passive discovery templates   │
└────────────────────────┬────────────────────────────────┘
                         │
              Intelligence Briefing
                         │
┌────────────────────────▼────────────────────────────────┐
│                PHASE 2: CLAUDE AI ENGINE                │
│                                                         │
│  • Parses full recon context in a single API call       │
│  • Chains findings: LFI + log = RCE, upload = shell    │
│  • JWT attacks: alg:none, HS256 brute, RS256→HS256      │
│  • SSRF → cloud metadata → IAM credential theft        │
│  • CAPTCHA bypass: OCR / 2captcha / Playwright          │
│  • Writes & runs custom Python/Bash exploit scripts     │
│  • Generates HTML report + curl/Python PoC per finding  │
└─────────────────────────────────────────────────────────┘
```

---

## Features

### Recon Pipeline
- **Subdomain discovery** — subfinder + amass + crt.sh certificate transparency, all running in parallel
- **Live target validation** — dnsx for DNS resolution, httpx for HTTP probing with title/tech/status
- **Tech fingerprinting** — whatweb + wafw00f identifies stack and WAF vendor with bypass hints
- **Directory bruteforce** — ffuf with per-URL unique output files, safe for parallel runs
- **Vulnerability scanning** — nuclei across CVEs, exposed panels, misconfigs, default logins
- **WordPress audit** — wpscan for users, plugins, themes, and known vulnerabilities
- **Screenshots** — gowitness captures all live targets for visual triage

### OSINT
- **Shodan integration** — auto IP/domain lookup returning open ports, service banners, CVEs, ASN, and org data using your API key
- **Google dorking** — 15 pre-built templates covering admin panels, backup files, `.env` exposure, API keys, login pages, and more. Built-in 2-second delay between requests to avoid rate limiting

### Exploit Engine
- **CAPTCHA bypass** — OCR-based solving via pytesseract for image challenges; 2captcha.com API for reCAPTCHA v2/v3 and hCaptcha; Playwright browser screenshots for complex flows
- **Smart fuzzing** — parameter-aware fuzzing with SQLi, XSS, SSTI, LFI, command injection, and path traversal payloads
- **JWT attacks** — algorithm confusion (alg:none), HS256 secret brute-force, RS256→HS256 key confusion
- **Credential testing** — multi-target login brute-force with form auto-detection and result verification
- **Custom scripts** — Claude writes and executes Python/Bash exploit scripts on the fly
- **PoC generation** — per-finding curl command and Python PoC saved to disk

### Cost & Performance
- **Local-first**: all tools run before any API call — zero token spend during recon
- **History compression**: conversation compressed every 12 turns, keeping last 8 full
- **Attack dedup**: tracks (tool, target) pairs to never repeat identical requests
- **Background mode**: detach with `-b` flag, logs to file, runs unattended

---

## Installation

### Prerequisites

```bash
pip install anthropic requests urllib3 pytesseract Pillow
```

For CAPTCHA browser screenshots (optional):
```bash
pip install playwright
playwright install chromium
```

### External Tools

SPECTER auto-installs missing tools on first run via `go install`, `apt`, `pip`, and `gem`. You can also pre-install manually:

```bash
# Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/sensepost/gowitness@latest
go install github.com/owasp-amass/amass/v4/...@latest

# System tools
sudo apt install whatweb wafw00f wpscan   # Debian/Ubuntu
# or
brew install whatweb wafw00f              # macOS
gem install wpscan                        # WPScan via Ruby

# Update nuclei templates
nuclei -update-templates
```

---

## Configuration

### Required

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
```

### Optional

```bash
export SHODAN_API_KEY="your_shodan_key"   # Enables Shodan OSINT
```

---

## Usage

### Basic

```bash
python red_team_agent.py https://target.com
```

### With Shodan OSINT

```bash
export SHODAN_API_KEY="your_key"
python red_team_agent.py https://target.com
```

### With CAPTCHA bypass

```bash
python red_team_agent.py https://target.com --captcha-key YOUR_2CAPTCHA_KEY
```

### Multiple targets

```bash
# From file (one URL per line)
python red_team_agent.py https://target.com --targets targets.txt

# With credentials for login testing
python red_team_agent.py https://target.com --creds admin:password123,user:test
python red_team_agent.py https://target.com --creds-file wordlist.txt
```

### Background mode

```bash
python red_team_agent.py https://target.com -b --log output.log
```

### Full options

```
usage: red_team_agent.py [target] [options]

positional arguments:
  target               Target URL (e.g. https://example.com)

options:
  -b, --background     Run detached in background
  --log FILE           Log file path (auto-named if omitted)
  --targets FILE       File with additional target URLs (one per line)
  --enum-subs          Force subdomain enumeration even for IPs
  --creds USER:PASS    Comma-separated credentials for login testing
  --creds-file FILE    Credentials file (user:pass per line)
  --captcha-key KEY    2captcha.com API key for reCAPTCHA/hCaptcha solving
  --shodan-key KEY     Shodan API key (alternative to env var)
```

---

## Output

SPECTER generates a structured HTML report at the end of each engagement:

- Executive summary with severity breakdown
- Per-finding details: vulnerability type, URL, evidence, CVSS-like impact
- Ready-to-run curl command per finding
- Python PoC script per confirmed vulnerability
- Full tool output log

Report saved as: `specter_report_<domain>_<timestamp>.html`

---

## Tool Stack

| Category | Tools |
|---|---|
| Subdomain enum | subfinder, amass, crt.sh, DNS brute |
| DNS validation | dnsx |
| HTTP probing | httpx |
| Tech detection | whatweb, wafw00f |
| Dir discovery | ffuf |
| Vuln scanning | nuclei |
| CMS audit | wpscan |
| Screenshots | gowitness |
| OSINT | Shodan API, Google dorks |
| CAPTCHA | pytesseract, 2captcha, Playwright |
| AI engine | Anthropic Claude Sonnet 4.6 |

---

## Cost Reference

| Scenario | Approx. Cost |
|---|---|
| Single target, no subdomains | ~$0.50–$1.50 |
| Single target + subdomain enum | ~$2–$4 |
| Multiple targets (5-10) | ~$3–$6 |
| Full engagement with pivoting | ~$4–$8 |

Cost is dominated by output tokens. Local recon (Phase 1) costs **$0**.

---

## Legal

This tool is intended **exclusively** for:
- Authorized penetration testing engagements
- Bug bounty programs (within scope)
- Internal security assessments with written permission
- Security research in controlled lab environments

Unauthorized use against systems you do not own or have explicit written permission to test is illegal. The author assumes no liability for misuse.

---

## License

[MIT](LICENSE) © 2026 Suleman Rehman
