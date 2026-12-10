# mailauth-check

[![tests](https://github.com/thibaultpy2006-ai/mailauth-check/actions/workflows/tests.yml/badge.svg)](https://github.com/thibaultpy2006-ai/mailauth-check/actions/workflows/tests.yml)

A command-line tool that checks a domain's **SPF**, **DMARC** and **DKIM** configuration using only its public DNS records (TXT queries). No packet is sent to the domain's servers: the analysis is passive.

## What it checks

| Check | What is examined |
|---|---|
| SPF | presence, single record, final qualifier (`-all`, `~all`, `?all`, `+all`), `ptr` mechanism, number of DNS lookups (limit of 10, RFC 7208) with recursive resolution of `include` and `redirect`, loop protection |
| DMARC | presence, policy (`none`, `quarantine`, `reject`), `pct`, `sp`, `rua` reporting address |
| DKIM | common selectors and user-supplied selectors, revoked key, likely size of an RSA key |

Known limitation: a DKIM selector cannot be discovered from DNS. If no common selector answers, the tool reports it as information, not as an error. To test a specific selector, use `--selector`.

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/mailauth-check.git
cd mailauth-check
python -m pip install .
```

## Usage

```bash
mailauth-check example.com
mailauth-check example.com example.org --selector prod2026
mailauth-check example.com --json
```

Output levels: `[OK]`, `[INFO]`, `[WARN]`, `[CRIT]`.

Exit code: `0` no critical issue, `1` at least one critical issue, `2` invalid domain or DNS not answering (no verdict is given rather than a false "no SPF"). This makes it usable in continuous integration.

## Use as a library

```python
from mailauth_check import analyze

for check in analyze("example.com"):
    print(check.name, check.record)
    for finding in check.findings:
        print("  ", finding.severity, finding.message)
```

## Tests

```bash
python -m unittest discover -s tests
```

The tests use a fake DNS resolver and need no network access.

## Responsible use

Only analyse domains you are responsible for or are authorised to audit. The records read are public, but the results can reveal weaknesses that could be exploited for spoofing.

## Licence

MIT
