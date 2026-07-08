# btc_OSINT
# BTC Address OSINT Intelligence Tool

A forensic OSINT tool for analyzing Bitcoin addresses. It queries 17+ public data sources in parallel, correlates the results, and produces a structured Markdown and HTML report including a risk score, transaction graph, and identity correlation.

```
python btc_osint.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa(is not mine!!!!!!!!)
```

---

## Features

- **On-chain analysis** — balance, transaction history, UTXO patterns, mixing indicators (Blockchain.com, Mempool.space, Blockstream, Blockchair)
- **Abuse and sanctions lists** — OFAC SDN, Ransomwhere, BTCAbuse, CryptoScamDB
- **Transaction graph** — 1-hop graph with exchange attribution and a co-spending cluster heuristic, rendered as a Mermaid diagram (Markdown) and an interactive vis.js network (HTML)
- **Identity correlation** — username matching across GitHub, Reddit, BitcoinTalk, PGP keyservers, including Levenshtein-based similarity detection
- **Web and code search** — GitHub code search, Reddit, BitcoinTalk, PDF/document search, Pastebin, grep.app, URLScan.io, PublicWWW
- **Darknet search** — DarkSearch.io, Ahmia, OnionSearch (clearnet proxies), with optional native .onion search via a local Tor SOCKS5 proxy
- **Leak and breach checks** — HaveIBeenPwned, XposedOrNot, ProxyNova COMB, EmailRep.io (when an email address can be linked via PGP or GitHub)
- **IP intelligence** — geolocation and reputation (ip-api.com, GreyNoise) for IPs extracted from DNS history and web findings
- **Automatic risk score** (0-100) with a transparent breakdown of contributing factors
- Runs **without any API keys** — optional keys (GitHub, SecurityTrails, HIBP, GreyNoise, Bing, IntelX, EmailRep, Hunter.io) unlock additional data

---

## Installation

```bash
git clone https://github.com/optic-fiber/btc-osint-tool.git
cd btc-osint-tool
pip install -r requirements.txt
```

Missing dependencies are also installed automatically on first run.

### Optional API keys

Copy `.env.example` to `.env` and fill in any keys you have. All fields are optional — the tool works without them.

```bash
cp .env.example .env
```

| Key | Purpose | Free? |
|---|---|---|
| `GITHUB_TOKEN` | Higher rate limit for code search | Yes |
| `SECURITYTRAILS_KEY` | DNS history | Free tier |
| `HIBP_KEY` | HaveIBeenPwned breach check | Paid |
| `GREYNOISE_KEY` | IP reputation | Community key free |
| `BING_KEY` | Extended web search | 1000 requests/month free |
| `INTELX_KEY` | Selector search | Free tier after signup |
| `EMAILREP_KEY` | Email reputation | Free tier |
| `HUNTER_KEY` | Email verification | 25 requests/month free |

---

## Usage

```bash
python btc_osint.py <BITCOIN-ADDRESS>
python btc_osint.py <BITCOIN-ADDRESS> -o custom_report.md
```

Supports Legacy (`1...`), P2SH (`3...`), and Bech32/Bech32m (`bc1...`) addresses. The report is saved as both Markdown and an interactive HTML file (including the transaction graph), and is opened automatically.

---

## Example output

A sample report against a well-known public address (Satoshi Nakamoto's Bitcoin genesis address) is available at [`examples/report_genesis_address_demo.md`](examples/report_genesis_address_demo.md). This gives an idea of the output quality without exposing any real investigations.

---

## Legal / Disclaimer

This tool only queries **publicly accessible information** — blockchain explorers, public APIs, and publicly indexed web and darknet search engines. It does not access private, protected, or otherwise unauthorized data.

- Intended for research, journalism, and AML/compliance purposes.
- Results are **indicators, not proof**. Risk scores are heuristic and can produce false positives or false negatives.
- Use is at your own responsibility and must comply with applicable law, including data protection regulations.
- No guarantee is made regarding the accuracy, completeness, or timeliness of data from third-party sources.

---

## License

MIT — see [LICENSE](LICENSE)

---

## A note on how this was built

This tool was largely built with AI assistance ("vibe coded"). Concretely, that means:

- The underlying approach (which sources to combine, how the risk scoring works, the heuristics for mixing detection and wallet clustering) came from my own research and design decisions.
- Most of the implementation was written with LLM assistance and has not been audited line by line.
- No formal security audit has been performed. Do not use this unreviewed for production purposes, sensitive investigations, or anything legally consequential.
- Use at your own risk. No claim is made to completeness, correctness, or legal soundness of the results (see the Legal section above).
- Bugs, misclassified risk scores, or incorrect handling of individual APIs are likely. Issues and pull requests are welcome.

I'm stating this openly because I'd rather be upfront about the tool's origin and maturity than give the impression of a finished, audited product.
