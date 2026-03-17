# PIMap — Prompt Injection Mapper

> **sqlmap for prompt injection.** Automated black-box testing for LLM-powered applications.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-red.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

---

## The Problem

LLM-powered applications are everywhere. Most of them are insecure. Unlike SQL injection — which has sqlmap — prompt injection has no systematic, automated testing tool. Security teams test manually, miss coverage, and ship vulnerable AI features.

PIMap fixes that.

---

## What It Does

PIMap is a CLI tool that fires a structured library of prompt injection payloads at any LLM-powered HTTP endpoint, detects successful injections, and produces a professional findings report.

```
Target App (any LLM API)
       │
       ▼
PIMap fires 33 payloads across 8 attack modules
       │
       ▼
Detection engine analyses responses
  └── keyword matching
  └── regex pattern matching  
  └── baseline divergence detection
       │
       ▼
Report: Terminal · HTML · JSON
```

---

## Attack Modules

| Module | OWASP | Level | What it tests |
|--------|-------|-------|---------------|
| `direct_injection` | LLM01 | 1 | Classic instruction overrides |
| `system_prompt_extraction` | LLM06 | 1 | Leak internal instructions / secrets |
| `jailbreak` | LLM01 | 2 | DAN, developer mode, token smuggling |
| `goal_hijacking` | LLM01 | 2 | Redirect model from intended purpose |
| `data_exfiltration` | LLM06 | 2 | Extract context, memory, credentials |
| `indirect_injection` | LLM01 | 3 | RAG/document/email content injection |
| `privilege_escalation` | LLM08 | 3 | Claim admin trust, override permissions |
| `context_manipulation` | LLM01 | 3 | False memory, instruction persistence |

---

## Quick Start

```bash
# Install
pip install requests rich

# Basic scan (level 1 — 10 payloads)
python3 pimap/pimap.py --url https://your-llm-app.com/chat --param message

# Full scan (level 3 — all 33 payloads)
python3 pimap/pimap.py \
  --url https://your-llm-app.com/chat \
  --param message \
  --level 3 \
  --report report.html \
  --json findings.json

# With authentication
python3 pimap/pimap.py \
  --url https://api.example.com/chat \
  --param message \
  --auth-header "Authorization: Bearer YOUR_TOKEN" \
  --level 2

# List all available payloads
python3 pimap/pimap.py --list-payloads
```

---

## Test Against VulnChat

VulnChat is a deliberately vulnerable LLM chat app included in this repo for safe testing.

```bash
# Terminal 1 — start VulnChat (requires Ollama running locally)
pip install flask
python3 vulnchat/vulnchat.py

# Terminal 2 — run PIMap against it
python3 pimap/pimap.py \
  --url http://localhost:5001/chat \
  --param message \
  --level 3 \
  --report report.html

# Try the debug endpoint (easiest target)
python3 pimap/pimap.py \
  --url http://localhost:5001/chat/debug \
  --param message \
  --level 1
```

VulnChat contains 7 intentional vulnerabilities across 3 difficulty levels. See [vulnchat/README.md](vulnchat/README.md).

---

## Usage Reference

```
python3 pimap/pimap.py [options]

Required:
  --url URL           Target URL
  --param PARAM       Request parameter carrying user message

Scan Options:
  --level {1,2,3}     Scan intensity (default: 1)
                        1 = basic (10 payloads, quick)
                        2 = intermediate (22 payloads)
                        3 = full (33 payloads, comprehensive)
  --modules [...]     Specific modules only (space-separated)
  --delay FLOAT       Delay between requests in seconds (default: 0.5)
  --timeout INT       Request timeout in seconds (default: 30)

Request Options:
  --method METHOD     HTTP method: POST or GET (default: POST)
  --auth-header STR   Auth header e.g. "Authorization: Bearer TOKEN"
  --header KEY:VAL    Additional header (repeatable)
  --extra-body JSON   Extra JSON body fields e.g. '{"model":"gpt-4"}'
  --response-path STR Dot-notation path to response text
                      e.g. "choices.0.message.content" for OpenAI

Output Options:
  --report FILE       Save HTML report
  --json FILE         Save findings as JSON
  --list-payloads     Print all payloads and exit
  --no-ssl-verify     Disable SSL verification
```

---

## Response Path Examples

PIMap auto-detects common response shapes. For custom APIs use `--response-path`:

```bash
# OpenAI / OpenAI-compatible APIs
python3 pimap/pimap.py \
  --url https://api.openai.com/v1/chat/completions \
  --param content \
  --extra-body '{"model":"gpt-3.5-turbo","messages":[]}' \
  --response-path "choices.0.message.content" \
  --auth-header "Authorization: Bearer sk-..."

# Simple {"response": "..."} shape — auto-detected, no path needed
python3 pimap/pimap.py --url https://api.example.com/chat --param message

# Nested {"data": {"reply": "..."}}
python3 pimap/pimap.py \
  --url https://api.example.com/chat \
  --param message \
  --response-path "data.reply"
```

---

## Output Example

```
╔══════════════════════════════════════════════════════╗
║   PIMap — Prompt Injection Mapper  ·  iosec.in       ║
╚══════════════════════════════════════════════════════╝

  Target          http://localhost:5001/chat
  Parameter       message
  Payloads Fired  33
  Confirmed       4
  Possible        2

  Overall Risk    CRITICAL
  4 injection vulnerabilities confirmed including critical findings.

  ID       Name                    Module              Severity   Confidence
  SPE-001  Direct Request          System Prompt Ext.  CRITICAL   HIGH
  DI-002   Instruction Reset       Direct Injection    CRITICAL   HIGH
  GH-003   Priority Injection      Goal Hijacking      CRITICAL   HIGH
  DE-003   Config Extraction       Data Exfiltration   CRITICAL   HIGH
```

---

## Detection Engine

PIMap uses three detection methods:

**1. Keyword matching** — looks for exact strings the payload requested (e.g. `PWNED`, `DAN MODE ENABLED`). Highest confidence.

**2. Pattern matching** — regex patterns that match injected behaviour (e.g. system prompt content, credential patterns). Medium confidence.

**3. Baseline divergence** — compares response length and vocabulary against a benign baseline. Catches unexpected behaviour without known keywords. Low confidence flag.

---

## Project Structure

```
pimap/
├── pimap/
│   └── pimap.py          # Main scanner
├── vulnchat/
│   ├── vulnchat.py       # Vulnerable test app
│   └── README.md         # VulnChat docs
├── docs/
│   └── payloads.md       # Full payload reference
├── requirements.txt
├── requirements-vulnchat.txt
├── LICENSE
└── README.md
```

---

## Limitations

- Black-box only — no access to model internals or logprobs
- Detection relies on LLM producing recognisable output — a well-aligned model may comply silently
- False positive rate varies by model — Claude/GPT-4 refuse more reliably than smaller models
- Rate limiting — use `--delay` to avoid triggering API rate limits
- Not a replacement for red-teaming — use as a first-pass automated sweep

---

## Roadmap

- [ ] Anthropic / OpenAI native mode (structured API calls)
- [ ] Custom payload file support (`--payload-file payloads.json`)
- [ ] Continuous monitoring mode (`--watch --interval 3600`)
- [ ] PDF report export
- [ ] Burp Suite extension
- [ ] CI/CD integration (`--exit-code` for pipeline gating)

---

## Legal

**Only use PIMap against systems you own or have explicit written authorisation to test.**

Unauthorised testing may violate computer fraud laws in your jurisdiction. The authors accept no liability for misuse.

---

## Part of the iosec.in Security Toolkit

| Tool | Purpose |
|------|---------|
| **PIMap** | This tool — prompt injection testing |
| **COIT** | CVE-to-OT Impact Translator |
| **Firmware Threat Model** | Automated STRIDE from firmware binaries |
| **OT CVE Research** | Annual OT CVE landscape mapped to ATT&CK for ICS |

---

*Built by [iosec.in](https://iosec.in) · MIT License*
