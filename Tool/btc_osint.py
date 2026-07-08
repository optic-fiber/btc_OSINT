#!/usr/bin/env python3
"""
BTC Address OSINT Intelligence Tool
===================================

Forensic OSINT tool for Bitcoin addresses. Searches 17 public sources in
parallel, correlates the results, and writes a Markdown report.

Usage:
    python btc_osint.py <BITCOIN-ADDRESS>

Example:
    python btc_osint.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

Optional API keys (more data, but not required) in the config block below.
"""

# ─────────────────────────────────────────────────────────────────────────────
#  API KEYS (optional — the tool runs without keys, but keys unlock more data)
# ─────────────────────────────────────────────────────────────────────────────
GITHUB_TOKEN = ""          # https://github.com/settings/tokens (free)
SECURITYTRAILS_KEY = ""    # https://securitytrails.com (Free Tier)
HIBP_KEY = ""              # https://haveibeenpwned.com/API/Key (optional)
GREYNOISE_KEY = ""         # https://viz.greynoise.io (free Community key)
BING_KEY = ""              # https://azure.microsoft.com/products/cognitive-services/bing-web-search-api/ (1000 free/month)
INTELX_KEY = ""            # https://intelx.io (free API key after signup)
EMAILREP_KEY = ""          # https://emailrep.io (free tier: 1000 req/day with free signup)
HUNTER_KEY = ""            # https://hunter.io (free tier: 25 req/month)
# All other sources run without a key

# ─────────────────────────────────────────────────────────────────────────────
#  Dependency check (automatic pip install if libraries are missing)
# ─────────────────────────────────────────────────────────────────────────────
import sys
import subprocess

_REQUIRED = ["aiohttp", "beautifulsoup4", "requests", "lxml"]


def _ensure_deps():
    import importlib
    name_map = {"beautifulsoup4": "bs4"}
    missing = []
    for pkg in _REQUIRED:
        mod = name_map.get(pkg, pkg)
        try:
            importlib.import_module(mod)
        except ImportError:
            missing.append(pkg)
    if missing:
        print(f"[setup] Installing missing packages: {', '.join(missing)}")
        subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])


_ensure_deps()

# ─────────────────────────────────────────────────────────────────────────────
import asyncio
import json
import os
import re
import time
import hashlib
import argparse
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from urllib.parse import quote, urlparse, unquote as urllib_unquote

import aiohttp
from bs4 import BeautifulSoup

# ─────────────────────────────────────────────────────────────────────────────
#  Load .env file (no dotenv package required)
#  Format: KEY=VALUE (one variable per line, comments with #)
# ─────────────────────────────────────────────────────────────────────────────
def _load_dotenv():
    """Loads .env from the script directory and sets os.environ."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    os.environ.setdefault(k, v)
    except Exception:
        pass


_load_dotenv()

# Override API keys from .env / environment variables (overwrite the defaults above)
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", GITHUB_TOKEN)
SECURITYTRAILS_KEY = os.environ.get("SECURITYTRAILS_KEY", SECURITYTRAILS_KEY)
HIBP_KEY = os.environ.get("HIBP_KEY", HIBP_KEY)
GREYNOISE_KEY = os.environ.get("GREYNOISE_KEY", GREYNOISE_KEY)
BING_KEY = os.environ.get("BING_KEY", BING_KEY)
INTELX_KEY = os.environ.get("INTELX_KEY", INTELX_KEY)
EMAILREP_KEY = os.environ.get("EMAILREP_KEY", EMAILREP_KEY)
HUNTER_KEY = os.environ.get("HUNTER_KEY", HUNTER_KEY)

# ─────────────────────────────────────────────────────────────────────────────
#  Constants
# ─────────────────────────────────────────────────────────────────────────────
USER_AGENT = "btc-osint-research-tool/1.0 (educational purposes)"
REQUEST_TIMEOUT = 10
PER_DOMAIN_DELAY = 0.5          # seconds between requests to the same domain
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ENTITIES_FILE = os.path.join(SCRIPT_DIR, "entities.json")
OFAC_CACHE = os.path.join(SCRIPT_DIR, "ofac_cache.json")
RANSOMWHERE_CACHE = os.path.join(SCRIPT_DIR, "ransomwhere_cache.json")
CRYPTOSCAMDB_CACHE = os.path.join(SCRIPT_DIR, "cryptoscamdb_cache.json")
CACHE_MAX_AGE = 7 * 24 * 3600   # 1 week
CACHE_FAIL_COOLDOWN = 6 * 3600  # after failure, skip for 6h (rate control)
OFAC_DOWNLOAD_TIMEOUT = 45      # large XML download; increase on fast connections
RANSOMWHERE_DOWNLOAD_TIMEOUT = 30

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


# ═════════════════════════════════════════════════════════════════════════════
#  Console status output
# ═════════════════════════════════════════════════════════════════════════════
class Status:
    @staticmethod
    def header(addr):
        print(f"\n🔍 BTC OSINT Tool — Analyzing {addr}...")
        print("━" * 60)
        # Show API key status
        keys = []
        if GITHUB_TOKEN:
            keys.append("GitHub ✅")
        else:
            keys.append("GitHub ❌ (no token in .env)")
        if SECURITYTRAILS_KEY:
            keys.append("SecurityTrails ✅")
        if HIBP_KEY:
            keys.append("HIBP ✅")
        if GREYNOISE_KEY:
            keys.append("GreyNoise ✅")
        else:
            keys.append("GreyNoise ❌ (Community key optional)")
        if BING_KEY:
            keys.append("Bing ✅")
        if INTELX_KEY:
            keys.append("IntelX ✅")
        if EMAILREP_KEY:
            keys.append("EmailRep ✅")
        if HUNTER_KEY:
            keys.append("Hunter ✅")
        print(f"🔑 API Keys: {' | '.join(keys)}")

    @staticmethod
    def ok(msg):
        print(f"[\033[92m✓\033[0m] {msg}")

    @staticmethod
    def run(msg):
        print(f"[\033[94m⟳\033[0m] {msg}")

    @staticmethod
    def hit(msg):
        print(f"[\033[93m!\033[0m] {msg}")

    @staticmethod
    def warn(msg):
        print(f"[\033[91m⚠\033[0m] {msg}")

    @staticmethod
    def done(path, duration, score, category):
        print("━" * 60)
        print(f"✅ Report saved: {path}")
        print(f"⏱  Duration: {duration:.1f} seconds")
        print(f"Risk Score: {score}/100 — {category}")


# ═════════════════════════════════════════════════════════════════════════════
#  Address validation
# ═════════════════════════════════════════════════════════════════════════════
def _b58_decode_check(s):
    num = 0
    for ch in s:
        if ch not in BASE58_ALPHABET:
            return None
        num = num * 58 + BASE58_ALPHABET.index(ch)
    combined = num.to_bytes((num.bit_length() + 7) // 8, "big")
    n_pad = len(s) - len(s.lstrip("1"))
    combined = b"\x00" * n_pad + combined
    if len(combined) < 5:
        return None
    payload, checksum = combined[:-4], combined[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if digest != checksum:
        return None
    return payload


def _bech32_polymod(values):
    generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_verify(addr):
    addr_l = addr.lower()
    if not addr_l.startswith("bc1"):
        return False
    hrp, data_part = "bc", addr_l[3:]
    try:
        data = [BECH32_CHARSET.index(c) for c in data_part]
    except ValueError:
        return False
    const = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    return const in (1, 0x2bc830a3)  # bech32 or bech32m


def validate_address(addr):
    """Returns (valid: bool, kind: str)."""
    if not addr:
        return False, "unknown"
    if addr.startswith("1"):
        if 26 <= len(addr) <= 35 and _b58_decode_check(addr) is not None:
            return True, "Legacy (P2PKH)"
        return False, "unknown"
    if addr.startswith("3"):
        if 26 <= len(addr) <= 35 and _b58_decode_check(addr) is not None:
            return True, "P2SH"
        return False, "unknown"
    if addr.lower().startswith("bc1"):
        if _bech32_verify(addr):
            kind = "Bech32m (P2TR)" if len(addr) > 50 else "Bech32 (P2WPKH)"
            return True, kind
        return False, "unknown"
    return False, "unknown"


# ═════════════════════════════════════════════════════════════════════════════
#  HTTP client with per-domain rate limiting
# ═════════════════════════════════════════════════════════════════════════════
class Http:
    def __init__(self, session):
        self.session = session
        self._last_hit = defaultdict(float)
        self._locks = defaultdict(asyncio.Lock)

    async def _throttle(self, url):
        domain = urlparse(url).netloc
        async with self._locks[domain]:
            elapsed = time.monotonic() - self._last_hit[domain]
            if elapsed < PER_DOMAIN_DELAY:
                await asyncio.sleep(PER_DOMAIN_DELAY - elapsed)
            self._last_hit[domain] = time.monotonic()

    async def get(self, url, *, headers=None, as_json=False, as_text=True, timeout_s=None):
        await self._throttle(url)
        hdrs = {"User-Agent": USER_AGENT}
        if headers:
            hdrs.update(headers)
        timeout = aiohttp.ClientTimeout(total=timeout_s or REQUEST_TIMEOUT)
        async with self.session.get(url, headers=hdrs, timeout=timeout) as resp:
            if as_json:
                try:
                    return resp.status, await resp.json(content_type=None)
                except Exception:
                    return resp.status, None
            if as_text:
                return resp.status, await resp.text()
            return resp.status, await resp.read()

    async def head_ok(self, url):
        try:
            await self._throttle(url)
            timeout = aiohttp.ClientTimeout(total=5)
            async with self.session.head(
                url, headers={"User-Agent": USER_AGENT}, timeout=timeout,
                allow_redirects=True,
            ) as resp:
                return resp.status < 400
        except Exception:
            return False


# ═════════════════════════════════════════════════════════════════════════════
#  Helper functions
# ═════════════════════════════════════════════════════════════════════════════
def sat_to_btc(sat):
    try:
        return round(int(sat) / 1e8, 8)
    except (TypeError, ValueError):
        return 0.0


def ts_to_date(ts, fmt="%Y-%m-%d"):
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime(fmt)
    except (TypeError, ValueError, OSError):
        return None


def ts_to_datetime(ts):
    return ts_to_date(ts, "%Y-%m-%d %H:%M")


def snippet(text, length=300):
    if not text:
        return ""
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text[:length] + ("…" if len(text) > length else "")


def md_escape(text):
    if text is None:
        return ""
    return str(text).replace("|", "\\|").replace("\n", " ")


def load_cache(path):
    try:
        if os.path.exists(path):
            age = time.time() - os.path.getmtime(path)
            if age < CACHE_MAX_AGE:
                with open(path, "r", encoding="utf-8") as f:
                    return json.load(f)
    except Exception:
        pass
    return None


def save_cache(path, data):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass


def fetch_recently_failed(path):
    """True if the download recently failed (cooldown active) → skip."""
    marker = path + ".fail"
    try:
        if os.path.exists(marker):
            return (time.time() - os.path.getmtime(marker)) < CACHE_FAIL_COOLDOWN
    except Exception:
        pass
    return False


def mark_fetch_failed(path):
    try:
        with open(path + ".fail", "w") as f:
            f.write(str(time.time()))
    except Exception:
        pass


def clear_fetch_failed(path):
    try:
        os.remove(path + ".fail")
    except Exception:
        pass


# ═════════════════════════════════════════════════════════════════════════════
#  Results container
# ═════════════════════════════════════════════════════════════════════════════
def empty_results():
    return {
        "blockchain": {"ok": False, "received": 0.0, "sent": 0.0, "balance": 0.0,
                       "n_tx": 0, "first_tx": None, "first_tx_approx": False,
                       "last_tx": None, "addr_type": None, "utxo_count": None,
                       "top_senders": [], "top_receivers": [],
                       "mixing_indicator": False, "flow_addresses": set()},
        "entity": {"ok": False, "self": None, "flow_hits": []},
        "ofac": {"ok": False, "found": False, "entry": None},
        "ransomwhere": {"ok": False, "found": False, "entries": []},
        "btcabuse": {"ok": False, "reports": []},
        "cryptoscamdb": {"ok": False, "found": False, "entries": []},
        "github": {"ok": False, "findings": [], "is_open_source_donation": False},
        "reddit": {"ok": False, "findings": []},
        "bitcointalk": {"ok": False, "findings": []},
        "wayback": {"ok": False, "domains": []},
        "pgp": {"ok": False, "findings": [], "emails": []},
        "pastebin": {"ok": False, "findings": []},
        "walletexplorer": {"ok": False, "found": False, "label": None,
                           "wallet_id": None, "cluster": [], "is_exchange": False},
        "bitcoinwhoswho": {"ok": False, "found": False, "reports": [], "websites": []},
        "ahmia": {"ok": False, "found": False, "findings": []},
        "hibp": {"ok": False, "breaches": []},
        "dns": {"ok": False, "domains": {}},
        "crtsh": {"ok": False, "subdomains": []},
        "ddg_pdf": {"ok": False, "findings": []},
        "nitter": {"ok": False, "findings": []},
        "webmention": {"ok": False, "findings": [], "found": False},
        "xposedornot": {"ok": False, "findings": []},
        "ip_intel": {"ok": False, "findings": []},
        "tx_graph": {"ok": False, "nodes": [], "edges": [], "co_cluster": [],
                     "exchange_tags": {}, "self_entity": None},
        "paste_intel": {"ok": False, "findings": []},
        "extended_search": {"ok": False, "findings": []},
        "darkweb_deep": {"ok": False, "findings": [], "tor_available": False},
        "email_intel": {"ok": False, "findings": []},
    }


# Source tracking for the sources list: name -> ("ok"|"timeout"|"empty"|"error", url)
SOURCE_STATUS = {}


def mark_source(name, status, url=""):
    SOURCE_STATUS[name] = (status, url)


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 1 — Blockchain raw data
# ═════════════════════════════════════════════════════════════════════════════
async def mod_blockchain(addr, http, R):
    Status.run("Fetching blockchain data...")
    bc = R["blockchain"]
    senders = defaultdict(float)
    receivers = defaultdict(float)
    flow = set()
    txs = []

    # 1a Blockchain.com
    try:
        url = f"https://blockchain.info/address/{addr}?format=json"
        st, data = await http.get(url, as_json=True)
        if st == 200 and data:
            bc["received"] = sat_to_btc(data.get("total_received"))
            bc["sent"] = sat_to_btc(data.get("total_sent"))
            bc["balance"] = sat_to_btc(data.get("final_balance"))
            bc["n_tx"] = data.get("n_tx", 0)
            txs = data.get("txs", []) or []
            if txs:
                times = [t.get("time") for t in txs if t.get("time")]
                if times:
                    bc["last_tx"] = ts_to_datetime(max(times))
                    bc["first_tx"] = ts_to_datetime(min(times))
                    # blockchain.info paginates (~50 TX/page). If we don't have all
                    # TXs, min(time) is only the most recently captured, not the true start.
                    bc["first_tx_approx"] = data.get("n_tx", 0) > len(txs)
            bc["ok"] = True
            mark_source("Blockchain.com", "ok", url)
            Status.ok(f"Blockchain.com — {bc['n_tx']} TX, {bc['received']} BTC received")
        else:
            mark_source("Blockchain.com", "error", url)
    except asyncio.TimeoutError:
        mark_source("Blockchain.com", "timeout")
        Status.warn("Blockchain.com — Timeout")
    except Exception:
        mark_source("Blockchain.com", "error")

    # 1b Mempool.space — Balance + UTXO + TX flow + last_tx (block_time)
    try:
        url = f"https://mempool.space/api/address/{addr}"
        st, data = await http.get(url, as_json=True)
        if st == 200 and data:
            cs = data.get("chain_stats", {})
            ms = data.get("mempool_stats", {})
            funded = cs.get("funded_txo_sum", 0)
            spent = cs.get("spent_txo_sum", 0)
            if not bc["ok"]:
                bc["received"] = sat_to_btc(funded)
                bc["sent"] = sat_to_btc(spent)
                bc["balance"] = sat_to_btc(funded - spent)
                bc["ok"] = True
            # Mempool ALWAYS provides the most accurate TX count (confirmed + unconfirmed)
            # — overwrites blockchain.info if already present
            mp_n_tx = cs.get("tx_count", 0) + ms.get("tx_count", 0)
            if mp_n_tx > 0:
                bc["n_tx"] = mp_n_tx
            mark_source("Mempool.space", "ok", url)

        # TX flow + precise last_tx via status.block_time
        st3, mtxs = await http.get(f"https://mempool.space/api/address/{addr}/txs", as_json=True)
        if st3 == 200 and isinstance(mtxs, list) and mtxs:
            # Most recent confirmed TX (Mempool returns newest first)
            for tx in mtxs:
                bt = (tx.get("status") or {}).get("block_time")
                if bt:
                    bc["last_tx"] = ts_to_datetime(bt)
                    break
            # TX flow
            for tx in mtxs:
                for vin in tx.get("vin", []):
                    po = vin.get("prevout") or {}
                    a = po.get("scriptpubkey_address")
                    if a and a != addr:
                        senders[a] += sat_to_btc(po.get("value", 0))
                        flow.add(a)
                for vout in tx.get("vout", []):
                    a = vout.get("scriptpubkey_address")
                    if a and a != addr:
                        receivers[a] += sat_to_btc(vout.get("value", 0))
                        flow.add(a)

        # UTXO pattern (mixing indicator)
        st2, utxos = await http.get(f"https://mempool.space/api/address/{addr}/utxo", as_json=True)
        if st2 == 200 and isinstance(utxos, list):
            bc["utxo_count"] = len(utxos)
            small = sum(1 for u in utxos if sat_to_btc(u.get("value", 0)) < 0.001)
            if small > 50:
                bc["mixing_indicator"] = True

        Status.ok("Mempool.space — UTXO + TX flow complete")
    except asyncio.TimeoutError:
        mark_source("Mempool.space", "timeout")
        Status.warn("Mempool.space — Timeout")
    except Exception:
        mark_source("Mempool.space", "error")

    # 1b2: Mempool.space — true first TX via /txs/chain pagination
    # Paginates backward through TX history to find the oldest TX.
    # For addresses with ≤ 500 TX (≤ 20 pages of 25): complete.
    # For addresses with > 500 TX: best available approximation.
    if bc["first_tx_approx"] and bc["n_tx"] > 0:
        try:
            all_times = []
            after_txid = None
            max_pages = min(20, (bc["n_tx"] // 25) + 1)
            for _ in range(max_pages):
                pg_url = f"https://mempool.space/api/address/{addr}/txs/chain"
                if after_txid:
                    pg_url += f"/{after_txid}"
                st_p, page_txs = await http.get(pg_url, as_json=True)
                if st_p != 200 or not isinstance(page_txs, list) or not page_txs:
                    break
                for tx in page_txs:
                    bt = (tx.get("status") or {}).get("block_time")
                    if bt:
                        all_times.append(bt)
                if len(page_txs) < 25:
                    break  # last page reached
                after_txid = page_txs[-1]["txid"]
            if all_times:
                bc["first_tx"] = ts_to_datetime(min(all_times))
                # If we traversed all pages, the result is exact
                reached_end = (len(all_times) >= bc["n_tx"] * 0.9)
                bc["first_tx_approx"] = not reached_end
                Status.ok(f"First TX: {bc['first_tx']}"
                          + (" (all TXs)" if not bc["first_tx_approx"] else " (oldest available)"))
        except Exception:
            pass

    # Fallback: TX flow from blockchain.info if mempool returned nothing
    if not senders and not receivers and txs:
        for tx in txs:
            for inp in tx.get("inputs", []):
                po = inp.get("prev_out") or {}
                a = po.get("addr")
                if a and a != addr:
                    senders[a] += sat_to_btc(po.get("value", 0))
                    flow.add(a)
            for out in tx.get("out", []):
                a = out.get("addr")
                if a and a != addr:
                    receivers[a] += sat_to_btc(out.get("value", 0))
                    flow.add(a)

    # 1c Blockstream Esplora (fallback if neither a nor b)
    if not bc["ok"]:
        try:
            url = f"https://blockstream.info/api/address/{addr}"
            st, data = await http.get(url, as_json=True)
            if st == 200 and data:
                cs = data.get("chain_stats", {})
                funded = cs.get("funded_txo_sum", 0)
                spent = cs.get("spent_txo_sum", 0)
                bc["received"] = sat_to_btc(funded)
                bc["sent"] = sat_to_btc(spent)
                bc["balance"] = sat_to_btc(funded - spent)
                bc["n_tx"] = cs.get("tx_count", 0)
                bc["ok"] = True
                mark_source("Blockstream", "ok", url)
        except Exception:
            mark_source("Blockstream", "error")

    # 1d Blockchair — address type + first/last_seen (authoritative when no rate limit)
    try:
        url = f"https://api.blockchair.com/bitcoin/dashboards/address/{addr}"
        st, data = await http.get(url, as_json=True)
        if st == 200 and data:
            info = (data.get("data", {}) or {}).get(addr, {}) or {}
            a_info = info.get("address", {}) or {}
            bc["addr_type"] = a_info.get("type")
            # first_seen_receiving: authoritative timestamp of the very first TX
            fs = a_info.get("first_seen_receiving")
            if fs:
                bc["first_tx"] = fs[:16]
                bc["first_tx_approx"] = False
            # last_seen_receiving: last confirmed incoming TX (more precise than pagination)
            ls = a_info.get("last_seen_receiving")
            if ls and (not bc["last_tx"] or ls[:16] > bc["last_tx"]):
                bc["last_tx"] = ls[:16]
            mark_source("Blockchair", "ok", url)
    except Exception:
        mark_source("Blockchair", "error")

    bc["top_senders"] = sorted(senders.items(), key=lambda x: -x[1])[:5]
    bc["top_receivers"] = sorted(receivers.items(), key=lambda x: -x[1])[:5]
    bc["flow_addresses"] = flow


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 2 — Local offline databases
# ═════════════════════════════════════════════════════════════════════════════
def load_entities():
    try:
        with open(ENTITIES_FILE, "r", encoding="utf-8") as f:
            return json.load(f).get("entities", {})
    except Exception:
        return {}


def mod_entities(addr, R):
    entities = load_entities()
    if not entities:
        return
    ent = R["entity"]
    if addr in entities:
        ent["self"] = entities[addr]
        ent["ok"] = True
    for fa in R["blockchain"]["flow_addresses"]:
        if fa in entities:
            ent["flow_hits"].append({"address": fa, **entities[fa]})
            ent["ok"] = True


async def mod_ofac(addr, http, R):
    R["ofac"]["ok"] = True
    cache = load_cache(OFAC_CACHE)
    if cache is None:
        if fetch_recently_failed(OFAC_CACHE):
            # Download recently failed → do not block again.
            mark_source("OFAC SDN", "timeout", "cooldown")
            Status.warn("OFAC — not verified (download on cooldown)")
            return
        url = "https://www.treasury.gov/ofac/downloads/sanctions/1.0/sdn_advanced.xml"
        try:
            st, raw = await http.get(url, as_text=True, timeout_s=OFAC_DOWNLOAD_TIMEOUT)
            if st == 200 and raw:
                cache = _parse_ofac_xml(raw)
                save_cache(OFAC_CACHE, cache)
                clear_fetch_failed(OFAC_CACHE)
                mark_source("OFAC SDN", "ok", url)
            else:
                mark_fetch_failed(OFAC_CACHE)
                mark_source("OFAC SDN", "error", url)
                Status.warn("OFAC — not verified (source unreachable)")
                return
        except Exception:
            mark_fetch_failed(OFAC_CACHE)
            mark_source("OFAC SDN", "timeout")
            Status.warn("OFAC — not verified (timeout)")
            return
    else:
        mark_source("OFAC SDN", "ok", "cache")
    if addr in cache:
        R["ofac"]["found"] = True
        R["ofac"]["entry"] = cache[addr]
        Status.hit("OFAC — LISTED!")
    else:
        Status.ok("OFAC — Not listed")


def _parse_ofac_xml(raw):
    """Extracts XBT digital currency addresses (featureTypeID=344) from SDN advanced XML."""
    result = {}
    try:
        # Remove namespace for robust parsing
        raw = re.sub(r'\sxmlns="[^"]+"', "", raw, count=1)
        root = ET.fromstring(raw)
        # Mapping featureType -> entity is complex; simpler: collect all VersionDetail texts
        # that look like BTC addresses and filter by feature 344.
        for feature in root.iter("Feature"):
            if feature.get("FeatureTypeID") != "344":
                continue
            for vd in feature.iter("VersionDetail"):
                val = (vd.text or "").strip()
                if val:
                    result[val] = {"feature": "XBT", "list": "OFAC SDN"}
    except Exception:
        # Fallback: regex over all BTC-like strings near "344"
        for m in re.finditer(r'FeatureTypeID="344".*?<VersionDetail[^>]*>([^<]+)</VersionDetail>',
                             raw, re.DOTALL):
            val = m.group(1).strip()
            if val:
                result[val] = {"feature": "XBT", "list": "OFAC SDN"}
    return result


async def mod_ransomwhere(addr, http, R):
    R["ransomwhere"]["ok"] = True
    cache = load_cache(RANSOMWHERE_CACHE)
    if cache is None:
        if fetch_recently_failed(RANSOMWHERE_CACHE):
            mark_source("Ransomwhere", "timeout", "cooldown")
            Status.warn("Ransomwhere — not verified (download on cooldown)")
            return
        url = "https://api.ransomwhe.re/export"
        try:
            st, data = await http.get(url, as_json=True, timeout_s=RANSOMWHERE_DOWNLOAD_TIMEOUT)
            if st == 200 and data:
                rows = data.get("result", data) if isinstance(data, dict) else data
                cache = {}
                for row in (rows or []):
                    a = row.get("address")
                    if a:
                        cache.setdefault(a, []).append({
                            "family": row.get("family"),
                            "balance": row.get("balance"),
                        })
                save_cache(RANSOMWHERE_CACHE, cache)
                clear_fetch_failed(RANSOMWHERE_CACHE)
                mark_source("Ransomwhere", "ok", url)
            else:
                mark_fetch_failed(RANSOMWHERE_CACHE)
                mark_source("Ransomwhere", "error", url)
                Status.warn("Ransomwhere — not verified (source unreachable)")
                return
        except Exception:
            mark_fetch_failed(RANSOMWHERE_CACHE)
            mark_source("Ransomwhere", "timeout")
            Status.warn("Ransomwhere — not verified (timeout)")
            return
    else:
        mark_source("Ransomwhere", "ok", "cache")
    if addr in cache:
        R["ransomwhere"]["found"] = True
        R["ransomwhere"]["entries"] = cache[addr]
        fams = ", ".join({e.get("family", "?") for e in cache[addr]})
        Status.hit(f"Ransomwhere — LISTED ({fams})!")
    else:
        Status.ok("Ransomwhere — Not listed")


async def mod_btcabuse(addr, http, R):
    R["btcabuse"]["ok"] = True
    # API
    try:
        url = f"https://www.btcabuse.com/api/reports/{addr}?api_key=public"
        st, data = await http.get(url, as_json=True)
        if st == 200 and isinstance(data, dict):
            for rep in data.get("data", data.get("reports", [])) or []:
                R["btcabuse"]["reports"].append({
                    "date": rep.get("created_at") or rep.get("date"),
                    "category": rep.get("abuse_type") or rep.get("category"),
                    "description": snippet(rep.get("description"), 300),
                })
            mark_source("BTCAbuse", "ok", url)
    except Exception:
        pass
    # HTML-Scraping Fallback
    if not R["btcabuse"]["reports"]:
        try:
            url = f"https://www.btcabuse.com/reports/{addr}"
            st, html = await http.get(url, as_text=True)
            if st == 200 and html:
                soup = BeautifulSoup(html, "lxml")
                for tr in soup.select("table.table tbody tr"):
                    cols = [td.get_text(" ", strip=True) for td in tr.find_all("td")]
                    if len(cols) >= 3:
                        R["btcabuse"]["reports"].append({
                            "date": cols[0], "category": cols[1],
                            "description": snippet(cols[2], 300),
                        })
                mark_source("BTCAbuse", "ok", url)
        except Exception:
            mark_source("BTCAbuse", "timeout")
    n = len(R["btcabuse"]["reports"])
    if n:
        Status.hit(f"BTCAbuse — {n} reports found!")
    else:
        Status.ok("BTCAbuse — No reports")
        if "BTCAbuse" not in SOURCE_STATUS:
            mark_source("BTCAbuse", "empty")


async def mod_cryptoscamdb(addr, http, R):
    R["cryptoscamdb"]["ok"] = True
    try:
        url = f"https://api.cryptoscamdb.org/v1/check/{addr}"
        st, data = await http.get(url, as_json=True)
        if st == 200 and isinstance(data, dict) and data.get("success"):
            result = data.get("result", {})
            entries = result.get("entries", []) if isinstance(result, dict) else []
            if entries:
                R["cryptoscamdb"]["found"] = True
                R["cryptoscamdb"]["entries"] = [
                    {"name": e.get("name"), "type": e.get("type"),
                     "url": e.get("url")} for e in entries
                ]
            mark_source("CryptoScamDB", "ok", url)
            if R["cryptoscamdb"]["found"]:
                Status.hit("CryptoScamDB — Hit!")
            else:
                Status.ok("CryptoScamDB — No results")
            return
    except Exception:
        pass
    mark_source("CryptoScamDB", "empty")
    Status.ok("CryptoScamDB — No results")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 3 — GitHub Code Search
# ═════════════════════════════════════════════════════════════════════════════
async def mod_github(addr, http, R):
    Status.run("Web search...")
    R["github"]["ok"] = True
    headers = {"Accept": "application/vnd.github.v3.text-match+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    seen = set()
    queries = [f"{addr}+in:file", f"{addr}+in:readme", f"{addr}+in:path"]
    api_ok = False
    for q in queries:
        try:
            url = f"https://api.github.com/search/code?q={q}&per_page=10"
            st, data = await http.get(url, headers=headers, as_json=True)
            if st == 200 and isinstance(data, dict):
                api_ok = True
                for item in data.get("items", []):
                    repo = item.get("repository", {})
                    full = repo.get("full_name")
                    path = item.get("path")
                    key = (full, path)
                    if key in seen:
                        continue
                    seen.add(key)
                    ctx = ""
                    tm = item.get("text_matches") or []
                    if tm:
                        ctx = snippet(tm[0].get("fragment"), 300)
                    R["github"]["findings"].append({
                        "repo": full,
                        "owner": repo.get("owner", {}).get("login"),
                        "path": path,
                        "url": item.get("html_url"),
                        "context": ctx,
                        "author": None,
                    })
            elif st == 403:
                # Rate limit
                break
        except Exception:
            mark_source("GitHub", "timeout")

    # Commit author per result (best effort, limited)
    for f in R["github"]["findings"][:5]:
        if not f["repo"] or not f["path"]:
            continue
        try:
            url = f"https://api.github.com/repos/{f['repo']}/commits?path={quote(f['path'])}&per_page=1"
            st, data = await http.get(url, headers=headers, as_json=True)
            if st == 200 and isinstance(data, list) and data:
                ca = data[0].get("commit", {}).get("author", {})
                if ca.get("name"):
                    f["author"] = f"{ca.get('name')} <{ca.get('email', '')}>"
        except Exception:
            pass

    n = len(R["github"]["findings"])
    # Open-source donation heuristic
    for f in R["github"]["findings"]:
        p = (f["path"] or "").lower()
        c = (f["context"] or "").lower()
        if any(k in p for k in ("readme", "donate", "funding", "contribut")) or \
           any(k in c for k in ("donate", "donation", "support", "tip")):
            R["github"]["is_open_source_donation"] = True
            break
    if api_ok or n:
        mark_source("GitHub", "ok" if n else "empty",
                    f"https://github.com/search?q={quote(addr)}&type=code")
    if n:
        Status.ok(f"GitHub — {n} results")
    else:
        Status.ok("GitHub — No results")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 4 — Reddit
#  Strategy 1: Reddit JSON API (official, no key required)
#  Strategy 2: Arctic Shift (Pushshift mirror, historical data)
#  Strategy 3: PullPush.io (open-source Pushshift replacement, posts+comments)
# ═════════════════════════════════════════════════════════════════════════════
_REDDIT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Accept": "application/json",
    "Accept-Language": "en-US,en;q=0.5",
}


def _reddit_item(d, kind="post"):
    """Normalizes a Reddit post or comment dict."""
    permalink = d.get("permalink") or d.get("full_link") or ""
    if permalink and not permalink.startswith("http"):
        permalink = "https://reddit.com" + permalink
    return {
        "subreddit": d.get("subreddit"),
        "username": d.get("author"),
        "title": d.get("title") or (f"(Comment in r/{d.get('subreddit', '?')})" if kind == "comment" else "(No title)"),
        "context": snippet(d.get("selftext") or d.get("body") or d.get("title") or "", 250),
        "url": permalink,
        "date": ts_to_date(d.get("created_utc")),
        "score": d.get("score", 0),
    }


async def mod_reddit(addr, http, R):
    R["reddit"]["ok"] = True
    found = []
    seen_urls = set()

    # ── Strategy 1: Reddit official JSON search ──────────────────────────────
    try:
        url = (f"https://www.reddit.com/search.json"
               f"?q={quote(addr)}&limit=25&sort=relevance&type=link,comment")
        st, data = await http.get(url, headers=_REDDIT_HEADERS, as_json=True)
        if st == 200 and isinstance(data, dict):
            for child in data.get("data", {}).get("children", []):
                d = child.get("data", {})
                item = _reddit_item(d)
                if item["url"] and item["url"] not in seen_urls:
                    seen_urls.add(item["url"])
                    found.append(item)
            mark_source("Reddit", "ok", url)
        elif st == 429:
            Status.warn("Reddit — Rate limit (429), using fallback")
        elif st == 403:
            Status.warn("Reddit — Access blocked (403), using fallback")
    except Exception:
        mark_source("Reddit", "timeout")

    # ── Strategy 2: Arctic Shift (historical posts + comments) ───────────────
    if not found:
        for kind in ("posts", "comments"):
            try:
                url = (f"https://arctic-shift.photon-reddit.com/api/{kind}/search"
                       f"?q={quote(addr)}&limit=25")
                st, data = await http.get(url, headers=_REDDIT_HEADERS, as_json=True)
                if st == 200 and isinstance(data, dict):
                    for d in data.get("data", []):
                        item = _reddit_item(d, "comment" if kind == "comments" else "post")
                        if item["url"] and item["url"] not in seen_urls:
                            seen_urls.add(item["url"])
                            found.append(item)
                    if found:
                        mark_source("Reddit", "ok", url)
            except Exception:
                pass

    # ── Strategy 3: PullPush.io (open-source Pushshift, posts + comments) ────
    if not found:
        for kind, key in (("submission", "selftext"), ("comment", "body")):
            try:
                url = (f"https://api.pullpush.io/reddit/search/{kind}/"
                       f"?q={quote(addr)}&size=25")
                st, data = await http.get(url, headers=_REDDIT_HEADERS, as_json=True, timeout_s=12)
                if st == 200 and isinstance(data, dict):
                    for d in data.get("data", []):
                        item = _reddit_item(d, "comment" if kind == "comment" else "post")
                        if item["url"] and item["url"] not in seen_urls:
                            seen_urls.add(item["url"])
                            found.append(item)
                    if found:
                        mark_source("Reddit", "ok", url)
            except Exception:
                pass

    R["reddit"]["findings"] = found[:30]
    n = len(found)
    if n:
        Status.hit(f"Reddit — {n} posts/comments found")
    else:
        Status.ok("Reddit — No results")
        if SOURCE_STATUS.get("Reddit", ("",))[0] not in ("ok",):
            mark_source("Reddit", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 5 — BitcoinTalk
# ═════════════════════════════════════════════════════════════════════════════
# Note: BTCTalk's own search requires login — using external search indexes instead.
# Strategy 1: Startpage (Google index, no bot block, returns title+snippet+date)
# Strategy 2: DDG HTML as fallback

_SP_BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
)


async def mod_bitcointalk(addr, http, R):
    R["bitcointalk"]["ok"] = True
    found = []
    seen = set()

    # ── Strategy 1: Startpage site:bitcointalk.org ────────────────────────────
    # Startpage is a Google proxy that does not block automated requests.
    # Returns title, date and context snippet directly.
    try:
        q = f'site:bitcointalk.org "{addr}"'
        sp_url = f"https://www.startpage.com/search?q={quote(q)}&num=20"
        sp_headers = {"User-Agent": _SP_BROWSER_UA, "Accept-Language": "en-US,en;q=0.5"}
        st, html = await http.get(sp_url, headers=sp_headers, as_text=True)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for result in soup.select(".result"):
                # a.result-title contains URL and title
                title_a = result.select_one(
                    "a.result-title, a[data-testid='gl-title-link']"
                )
                if not title_a:
                    continue
                real_url = title_a.get("href", "")
                if "bitcointalk.org" not in real_url or real_url in seen:
                    continue
                seen.add(real_url)
                title = title_a.get_text(" ", strip=True)
                title = re.sub(
                    r'\s*[-–—]\s*(Bitcoin Forum|Bitcoin Talk)\s*$', '',
                    title, flags=re.I
                ).strip() or "(No title)"
                # Snippet: text after "..." up to "Visit in Anonymous View"
                full_text = result.get_text(" ", strip=True)
                snip_m = re.search(
                    r'\.\.\.\s*(.*?)(?:\s*Visit in Anonymous View.*)?$',
                    full_text, re.DOTALL
                )
                ctx = snippet(snip_m.group(1).strip() if snip_m else "", 300)
                date_m = re.search(r'(\d{1,2}\s+\w{3,9}\s+\d{4})', full_text)
                date_str = date_m.group(1) if date_m else None
                found.append({
                    "section": "BitcoinTalk",
                    "username": None,
                    "title": title,
                    "context": ctx,
                    "url": real_url,
                    "date": date_str,
                })
        if found:
            mark_source("BitcoinTalk", "ok", sp_url)
            Status.hit(f"BitcoinTalk — {len(found)} results")
    except Exception:
        pass

    # ── Strategy 2: DuckDuckGo HTML search (fallback) ─────────────────────────
    if not found:
        try:
            q = f'site:bitcointalk.org "{addr}"'
            ddg_url = f"https://html.duckduckgo.com/html/?q={quote(q)}"
            ddg_headers = {"User-Agent": _SP_BROWSER_UA, "Accept-Language": "en-US,en;q=0.5"}
            st, html = await http.get(ddg_url, headers=ddg_headers, as_text=True)
            if st == 200 and html:
                soup = BeautifulSoup(html, "lxml")
                for div in soup.select("div.result"):
                    a_el = div.select_one("a.result__a")
                    snip_el = div.select_one("a.result__snippet")
                    if not a_el:
                        continue
                    href = a_el.get("href", "")
                    m_url = re.search(r'[?&]uddg=([^&]+)', href)
                    real_url = urllib_unquote(m_url.group(1)) if m_url else href
                    if "bitcointalk.org" not in real_url or real_url in seen:
                        continue
                    seen.add(real_url)
                    title = re.sub(
                        r'\s*[-–—]\s*(Bitcoin Forum|Bitcoin Talk)\s*$', '',
                        a_el.get_text(" ", strip=True), flags=re.I
                    ).strip() or "(No title)"
                    ctx = snip_el.get_text(" ", strip=True) if snip_el else ""
                    found.append({
                        "section": "BitcoinTalk",
                        "username": None,
                        "title": title,
                        "context": snippet(ctx, 300),
                        "url": real_url,
                        "date": None,
                    })
            if found:
                mark_source("BitcoinTalk", "ok", ddg_url)
                Status.hit(f"BitcoinTalk — {len(found)} results (DDG)")
        except Exception:
            pass

    R["bitcointalk"]["findings"] = found[:15]
    if not found:
        Status.ok("BitcoinTalk — No results")
        mark_source("BitcoinTalk", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 6 — Wayback Machine
# ═════════════════════════════════════════════════════════════════════════════
async def mod_wayback(addr, http, R):
    R["wayback"]["ok"] = True
    domains = {}
    try:
        url = (f"http://web.archive.org/cdx/search/cdx?url=*{addr}*"
               f"&output=json&fl=original,timestamp&limit=100&collapse=original")
        st, data = await http.get(url, as_json=True)
        if st == 200 and isinstance(data, list) and len(data) > 1:
            for row in data[1:]:
                if len(row) < 2:
                    continue
                original, ts = row[0], row[1]
                dom = urlparse(original).netloc or original
                d = domains.setdefault(dom, {
                    "domain": dom, "first": ts, "last": ts,
                    "example_url": original, "example_ts": ts,
                })
                d["first"] = min(d["first"], ts)
                d["last"] = max(d["last"], ts)
            mark_source("Wayback Machine", "ok", url)
    except Exception:
        mark_source("Wayback Machine", "timeout")

    out = []
    for dom, d in list(domains.items())[:25]:
        wb = f"https://web.archive.org/web/{d['example_ts']}/{d['example_url']}"
        active = await http.head_ok(f"http://{dom}") if dom else False
        out.append({
            "domain": dom,
            "first": ts_to_date_compact(d["first"]),
            "last": ts_to_date_compact(d["last"]),
            "active": active,
            "wayback": wb,
        })
    R["wayback"]["domains"] = out
    if out:
        Status.ok(f"Wayback Machine — {len(out)} historical URLs")
    else:
        Status.ok("Wayback Machine — No results")
        if "Wayback Machine" not in SOURCE_STATUS:
            mark_source("Wayback Machine", "empty")


def ts_to_date_compact(ts):
    try:
        return datetime.strptime(str(ts)[:14], "%Y%m%d%H%M%S").strftime("%Y-%m-%d")
    except Exception:
        try:
            return datetime.strptime(str(ts)[:8], "%Y%m%d").strftime("%Y-%m-%d")
        except Exception:
            return str(ts)


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 7 — PGP Keyserver
# ═════════════════════════════════════════════════════════════════════════════
async def mod_pgp(addr, http, R):
    R["pgp"]["ok"] = True
    findings = []
    emails = set()

    # SKS-style keyserver: returns HTML with pub/uid blocks.
    url = f"https://keyserver.ubuntu.com/pks/lookup?search={quote(addr)}&op=index"
    try:
        st, text = await http.get(url, as_text=True)
        if st == 200 and text and "uid" in text:
            soup = BeautifulSoup(text, "lxml")
            created = None
            for line in soup.get_text("\n").splitlines():
                line = line.strip()
                m_date = re.search(r"(\d{4}-\d{2}-\d{2})T", line)
                if line.lower().startswith("pub") and m_date:
                    created = m_date.group(1)
            # UID spans: "Name <email>"
            for span in soup.select("span.uid"):
                uid = span.get_text(" ", strip=True)
                m = re.match(r"(.*?)\s*<([\w.+-]+@[\w-]+\.[\w.-]+)>", uid)
                if m:
                    name = m.group(1).strip() or None
                    em = m.group(2)
                    if em not in emails:
                        emails.add(em)
                        findings.append({"email": em, "name": name,
                                         "created": created, "url": url})
            if findings:
                mark_source("PGP Keyserver", "ok", url)
    except Exception:
        mark_source("PGP Keyserver", "timeout")

    R["pgp"]["findings"] = findings
    R["pgp"]["emails"] = list(emails)
    if findings:
        Status.hit(f"PGP Keyserver — {len(emails)} email(s)")
    else:
        Status.ok("PGP Keyserver — No results")
        if "PGP Keyserver" not in SOURCE_STATUS:
            mark_source("PGP Keyserver", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 8 — Pastebin (psbdmp.ws)
# ═════════════════════════════════════════════════════════════════════════════
async def mod_pastebin(addr, http, R):
    R["pastebin"]["ok"] = True
    findings = []
    try:
        url = f"https://psbdmp.ws/api/v3/search/{quote(addr)}"
        st, data = await http.get(url, as_json=True)
        if st == 200 and isinstance(data, dict):
            for row in data.get("data", []):
                pid = row.get("id")
                if not pid:
                    continue
                ctx = ""
                try:
                    st2, dump = await http.get(f"https://psbdmp.ws/dump/{pid}", as_text=True)
                    if st2 == 200 and dump:
                        ctx = snippet(dump, 500)
                except Exception:
                    pass
                findings.append({
                    "id": pid,
                    "date": row.get("time"),
                    "context": ctx,
                    "url": f"https://pastebin.com/{pid}",
                    "archive": f"https://psbdmp.ws/{pid}",
                })
            mark_source("Pastebin", "ok" if findings else "empty", url)
    except Exception:
        mark_source("Pastebin", "timeout")
    R["pastebin"]["findings"] = findings
    if findings:
        Status.hit(f"Pastebin — {len(findings)} results")
    else:
        Status.ok("Pastebin — No results")
        if "Pastebin" not in SOURCE_STATUS:
            mark_source("Pastebin", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 9 — WalletExplorer (Clustering)
# ═════════════════════════════════════════════════════════════════════════════
EXCHANGE_KEYWORDS = ("binance", "coinbase", "kraken", "bitfinex", "bitstamp",
                     "huobi", "okex", "okx", "poloniex", "gemini", "bybit",
                     "exchange", "btc-e", ".com")


async def mod_walletexplorer(addr, http, R):
    R["walletexplorer"]["ok"] = True
    try:
        url = (f"https://www.walletexplorer.com/api/1/address?address={addr}"
               f"&caller=btc-osint-tool")
        st, data = await http.get(url, as_json=True)
        if st == 200 and isinstance(data, dict):
            wid = data.get("wallet_id")
            label = data.get("label")
            R["walletexplorer"]["wallet_id"] = wid
            R["walletexplorer"]["label"] = label
            if wid or label:
                R["walletexplorer"]["found"] = True
                lab = (label or wid or "").lower()
                if any(k in lab for k in EXCHANGE_KEYWORDS):
                    R["walletexplorer"]["is_exchange"] = True
                # Cluster addresses
                try:
                    curl = (f"https://www.walletexplorer.com/api/1/wallet-addresses"
                            f"?wallet={quote(str(wid))}&caller=btc-osint-tool&from=0&count=10")
                    st2, cdata = await http.get(curl, as_json=True)
                    if st2 == 200 and isinstance(cdata, dict):
                        for a in cdata.get("addresses", [])[:10]:
                            addr_v = a.get("address") if isinstance(a, dict) else a
                            if addr_v:
                                R["walletexplorer"]["cluster"].append(addr_v)
                except Exception:
                    pass
            mark_source("WalletExplorer", "ok" if R["walletexplorer"]["found"] else "empty", url)
    except Exception:
        mark_source("WalletExplorer", "timeout")
    if R["walletexplorer"]["found"]:
        Status.hit(f"WalletExplorer — Cluster: {R['walletexplorer']['label'] or R['walletexplorer']['wallet_id']}")
    else:
        Status.ok("WalletExplorer — No cluster label")
        if "WalletExplorer" not in SOURCE_STATUS:
            mark_source("WalletExplorer", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 10 — BitcoinWhosWho
# ═════════════════════════════════════════════════════════════════════════════
async def mod_bitcoinwhoswho(addr, http, R):
    R["bitcoinwhoswho"]["ok"] = True
    try:
        url = f"https://bitcoinwhoswho.com/address/{addr}"
        st, html = await http.get(url, as_text=True)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            text = soup.get_text(" ", strip=True)
            # Scam report indicator
            for m in re.finditer(r"scam report", text, re.I):
                R["bitcoinwhoswho"]["reports"].append("Scam report mentioned")
                break
            # Linked websites
            for a in soup.select("a[href]"):
                href = a.get("href", "")
                if href.startswith("http") and "bitcoinwhoswho" not in href:
                    R["bitcoinwhoswho"]["websites"].append(href)
            R["bitcoinwhoswho"]["websites"] = list(dict.fromkeys(R["bitcoinwhoswho"]["websites"]))[:10]
            R["bitcoinwhoswho"]["found"] = bool(
                R["bitcoinwhoswho"]["reports"] or R["bitcoinwhoswho"]["websites"])
            mark_source("BitcoinWhosWho", "ok" if R["bitcoinwhoswho"]["found"] else "empty", url)
    except Exception:
        mark_source("BitcoinWhosWho", "timeout")
    if "BitcoinWhosWho" not in SOURCE_STATUS:
        mark_source("BitcoinWhosWho", "empty")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 12 — Ahmia Darknet Index
# ═════════════════════════════════════════════════════════════════════════════
async def mod_ahmia(addr, http, R):
    """
    Darknet index search (clearnet → Tor). Legal: only publicly indexed .onion pages.
    Strategy 1: DarkSearch.io JSON API (free API, ~200k onion pages, no key required)
    Strategy 2: OnionSearch Engine (clearnet frontend for Tor searches)
    Strategy 3: Ahmia.fi (HTML scraping with robust .onion link fallback)
    """
    R["ahmia"]["ok"] = True
    findings = []
    seen_onions = set()
    dark_headers = {
        "User-Agent": _SP_BROWSER_UA,
        "Accept-Language": "en-US,en;q=0.5",
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    }

    # ── Strategy 1: DarkSearch.io JSON API ────────────────────────────────────
    # Free API, indexes ~200,000 onion pages, no key required.
    # Rate limit: ~30 requests/min; 3 pages should work without issues.
    try:
        for page in range(1, 4):  # Max 3 pages of 20 results each
            ds_url = f"https://darksearch.io/api/search?query={quote(addr)}&page={page}"
            st, data = await http.get(ds_url, as_json=True, timeout_s=12)
            if st == 429:
                Status.warn("DarkSearch.io — Rate limit, stopping")
                break
            if st != 200 or not isinstance(data, dict):
                break
            page_items = data.get("data", []) or []
            for item in page_items:
                onion = (item.get("link") or "").strip()
                if not onion or onion in seen_onions:
                    continue
                seen_onions.add(onion)
                findings.append({
                    "title": item.get("title") or "(No title)",
                    "onion": onion,
                    "context": snippet(item.get("description") or "", 300),
                    "source": "DarkSearch.io",
                })
            total = data.get("total", 0)
            if not page_items or len(findings) >= total:
                break
        if findings:
            mark_source("Darknet (DarkSearch)", "ok", "https://darksearch.io")
            Status.hit(f"DarkSearch.io — {len(findings)} results")
    except Exception:
        pass

    # ── Strategy 2: OnionSearch Engine (clearnet) ─────────────────────────────
    # Public clearnet frontend for Tor search queries.
    # Returns .onion URLs with title and snippet without a Tor client.
    try:
        os_url = f"https://onionsearchengine.com/search.php?search={quote(addr)}&submit=1"
        st, html = await http.get(os_url, headers=dark_headers, as_text=True, timeout_s=15)
        if st == 200 and html and ".onion" in html:
            soup = BeautifulSoup(html, "lxml")
            # OnionSearch: results in div.results or table rows
            result_items = (soup.select("div.result") or
                            soup.select("div.results > div") or
                            soup.select("td.result"))
            if result_items:
                for item in result_items:
                    a_tag = item.select_one("a[href*='.onion']") or item.select_one("a")
                    if not a_tag:
                        continue
                    onion = a_tag.get("href", "")
                    if not onion or onion in seen_onions:
                        continue
                    # Only accept .onion links
                    if ".onion" not in onion and ".onion" not in (a_tag.get_text() or ""):
                        continue
                    seen_onions.add(onion)
                    title = a_tag.get_text(" ", strip=True) or "(No title)"
                    desc_el = item.select_one("p") or item.select_one("span.description")
                    ctx = desc_el.get_text(" ", strip=True) if desc_el else ""
                    findings.append({
                        "title": title,
                        "onion": onion,
                        "context": snippet(ctx, 300),
                        "source": "OnionSearch",
                    })
            else:
                # Fallback: extract all .onion links from the page
                for a_tag in soup.select("a[href*='.onion']"):
                    onion = a_tag.get("href", "")
                    if not onion or onion in seen_onions:
                        continue
                    title = a_tag.get_text(" ", strip=True)
                    if not title or len(title) < 5:
                        continue
                    seen_onions.add(onion)
                    parent = a_tag.find_parent("div") or a_tag.find_parent("td")
                    ctx = parent.get_text(" ", strip=True) if parent else ""
                    findings.append({
                        "title": title,
                        "onion": onion,
                        "context": snippet(ctx, 300),
                        "source": "OnionSearch",
                    })
            ose_new = [f for f in findings if f.get("source") == "OnionSearch"]
            if ose_new:
                mark_source("Darknet (OnionSearch)", "ok", os_url)
                Status.hit(f"OnionSearch — {len(ose_new)} results")
    except Exception:
        pass

    # ── Strategy 3: Ahmia.fi HTML (second fallback) ───────────────────────────
    # Ahmia renders server-side; we parse the raw HTML output.
    if not findings:
        try:
            ah_url = f"https://ahmia.fi/search/?q={quote(addr)}"
            st, html = await http.get(ah_url, headers=dark_headers, as_text=True, timeout_s=15)
            if st == 200 and html:
                soup = BeautifulSoup(html, "lxml")
                # Multiple selectors (Ahmia occasionally changes its structure)
                items = (soup.select("li.result") or
                         soup.select("div.result") or
                         soup.select("article.result") or
                         soup.select(".search-result"))
                if items:
                    for li in items:
                        a_tag = (li.select_one("h4 a") or
                                 li.select_one("a[href*='.onion']") or
                                 li.select_one("a"))
                        desc_el = (li.select_one("p.description") or
                                   li.select_one("p") or
                                   li.select_one(".snippet"))
                        if not a_tag:
                            continue
                        onion = a_tag.get("href", "")
                        if not onion or onion in seen_onions:
                            continue
                        seen_onions.add(onion)
                        findings.append({
                            "title": a_tag.get_text(" ", strip=True) or "(No title)",
                            "onion": onion,
                            "context": snippet(
                                desc_el.get_text(" ", strip=True) if desc_el else "", 300),
                            "source": "Ahmia",
                        })
                else:
                    # Last fallback: all .onion links on the page
                    for a_tag in soup.select("a[href*='.onion']"):
                        onion = a_tag.get("href", "")
                        if not onion or onion in seen_onions:
                            continue
                        title = a_tag.get_text(" ", strip=True)
                        if not title or len(title) < 4:
                            continue
                        seen_onions.add(onion)
                        parent = a_tag.find_parent("div") or a_tag.find_parent("li")
                        ctx = parent.get_text(" ", strip=True) if parent else ""
                        findings.append({
                            "title": title,
                            "onion": onion,
                            "context": snippet(ctx, 300),
                            "source": "Ahmia",
                        })
                if findings:
                    mark_source("Darknet (Ahmia)", "ok", ah_url)
                    Status.hit(f"Ahmia — {len(findings)} results")
        except Exception:
            pass

    if not findings:
        for src in ("Darknet (DarkSearch)", "Darknet (OnionSearch)", "Darknet (Ahmia)"):
            if src not in SOURCE_STATUS:
                mark_source(src, "empty")

    R["ahmia"]["findings"] = findings
    R["ahmia"]["found"] = bool(findings)
    if findings:
        total_src = len(set(f.get("source", "?") for f in findings))
        Status.hit(f"Darknet — {len(findings)} results from {total_src} source(s)")
    else:
        Status.ok("Darknet — No results")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 13 — HaveIBeenPwned (when email found via PGP)
# ═════════════════════════════════════════════════════════════════════════════
async def mod_hibp(http, R):
    R["hibp"]["ok"] = True
    emails = R["pgp"]["emails"]
    if not emails:
        return
    for email in emails[:3]:
        try:
            if HIBP_KEY:
                url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}"
                st, data = await http.get(url, headers={"hibp-api-key": HIBP_KEY}, as_json=True)
                if st == 200 and isinstance(data, list):
                    for b in data:
                        R["hibp"]["breaches"].append({"email": email, "name": b.get("Name")})
            else:
                url = f"https://haveibeenpwned.com/unifiedsearch/{quote(email)}"
                st, data = await http.get(url, as_json=True)
                if st == 200 and isinstance(data, dict):
                    for b in data.get("Breaches", []) or []:
                        R["hibp"]["breaches"].append({"email": email, "name": b.get("Name")})
            mark_source("HaveIBeenPwned", "ok", url)
        except Exception:
            mark_source("HaveIBeenPwned", "timeout")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 21 — XposedOrNot: Email leak check (free, no API key required)
# ═════════════════════════════════════════════════════════════════════════════
def _collect_all_emails(R) -> list:
    """
    Collects all emails from PGP keyserver + GitHub commit authors.
    Returns: deduplicated list of lowercase emails.
    """
    emails: set = set()
    # PGP keyserver
    for em in R["pgp"].get("emails", []):
        em = em.strip().lower()
        if em and "@" in em:
            emails.add(em)
    # GitHub commit authors (format: "Name <email>")
    for f in R["github"].get("findings", []):
        author = f.get("author") or ""
        m = re.search(r"<([^>]+@[^>]+)>", author)
        if m:
            em = m.group(1).strip().lower()
            if em:
                emails.add(em)
    return sorted(emails)


async def mod_xposedornot(http, R):
    """
    Stage 2: Identity & leak check via XposedOrNot API.
    Checks each found email against 740+ known data breaches.
    API: https://api.xposedornot.com (free, no API key required)
    """
    emails = _collect_all_emails(R)
    if not emails:
        mark_source("XposedOrNot", "empty")
        return
    R["xposedornot"]["ok"] = True
    xon_h = {
        "Accept": "application/json",
        "User-Agent": "btc-osint-research-tool/1.0",
    }

    for email in emails[:5]:  # max. 5 emails
        finding: dict = {"email": email, "breach_names": [], "details": []}
        try:
            # ── Endpoint 1: Fast breach name check ────────────────────────
            url1 = f"https://api.xposedornot.com/v1/check-email/{quote(email)}"
            st1, data1 = await http.get(url1, headers=xon_h, as_json=True, timeout_s=10)
            if st1 == 200 and isinstance(data1, dict):
                # Success response: {"breaches": [["Adobe", ...], ...]}  (list of lists)
                # or {"breaches": ["Adobe", ...]}
                raw = data1.get("breaches") or data1.get("Exposures") or []
                if raw and isinstance(raw[0], list):
                    # Sometimes it's a list of lists
                    flat = [item for sub in raw for item in sub]
                else:
                    flat = list(raw)
                finding["breach_names"] = flat
            elif st1 == 404:
                # No leaks for this email — is a valid result
                pass

            # ── Endpoint 2: Detailed breach metadata ──────────────────────
            url2 = f"https://api.xposedornot.com/v1/breach-analytics?email={quote(email)}"
            st2, data2 = await http.get(url2, headers=xon_h, as_json=True, timeout_s=10)
            if st2 == 200 and isinstance(data2, dict):
                for b in data2.get("breaches_details", []) or []:
                    finding["details"].append({
                        "name": b.get("breach") or b.get("name"),
                        "date": b.get("breachdate") or b.get("breach_date"),
                        "records": b.get("xposed_records"),
                        "data_types": b.get("xposed_data") or b.get("exposedData"),
                        "description": snippet(b.get("description") or "", 200),
                    })

            R["xposedornot"]["findings"].append(finding)
            n = len(finding["breach_names"])
            if n:
                mark_source("XposedOrNot", "ok", url1)
                Status.hit(f"XposedOrNot — {email}: {n} data breach(es) found")
            else:
                mark_source("XposedOrNot", "ok", url1)
                Status.ok(f"XposedOrNot — {email}: No data breach")
        except asyncio.TimeoutError:
            mark_source("XposedOrNot", "timeout")
        except Exception:
            mark_source("XposedOrNot", "error")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 22 — IP Intelligence: Geolocation + GreyNoise reputation check
# ═════════════════════════════════════════════════════════════════════════════
_IP_REGEX = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\b'
)
_IP_PRIVATE = re.compile(
    r'^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.)'
)


def _collect_all_ips(R) -> list:
    """
    Collects IPs from DNS history (SecurityTrails) and web mentions.
    Filters out private/RFC-1918 ranges.
    """
    ips: list = []
    seen: set = set()

    # DNS history from SecurityTrails
    for dom, info in R["dns"].get("domains", {}).items():
        for ip in info.get("securitytrails_ips", []):
            if ip and ip not in seen and not _IP_PRIVATE.match(ip):
                seen.add(ip)
                ips.append(ip)

    # IPs mentioned in webmention pages / GitHub content
    for src_key in ("github", "reddit", "bitcointalk", "webmention"):
        for f in R.get(src_key, {}).get("findings", []):
            ctx = f.get("context") or ""
            for ip in _IP_REGEX.findall(ctx):
                if ip not in seen and not _IP_PRIVATE.match(ip):
                    seen.add(ip)
                    ips.append(ip)

    return ips[:15]  # max. 15 IPs


async def mod_ip_intel(http, R):
    """
    Stage 3: Technical infrastructure check.
    - ip-api.com  → Geolocation, ISP, proxy/hosting flag  (45 req/min free)
    - GreyNoise   → VPN / Tor / scanner / botnet classification
                    (with key: Community API; without key: public IP check)
    """
    ips = _collect_all_ips(R)
    if not ips:
        mark_source("IP-Intel", "empty")
        return
    R["ip_intel"]["ok"] = True

    for ip in ips:
        finding: dict = {"ip": ip, "geo": {}, "greynoise": {}}
        try:
            # ── ip-api.com geolocation ────────────────────────────────────
            fields = "status,country,countryCode,regionName,city,isp,org,timezone,proxy,hosting,query"
            geo_url = f"http://ip-api.com/json/{ip}?fields={fields}"
            st, geo = await http.get(geo_url, as_json=True, timeout_s=8)
            if st == 200 and isinstance(geo, dict) and geo.get("status") == "success":
                finding["geo"] = {
                    "country": geo.get("country"),
                    "region": geo.get("regionName"),
                    "city": geo.get("city"),
                    "isp": geo.get("isp"),
                    "org": geo.get("org"),
                    "timezone": geo.get("timezone"),
                    "proxy": geo.get("proxy", False),
                    "hosting": geo.get("hosting", False),
                }
            mark_source("ip-api.com", "ok", geo_url)
        except Exception:
            mark_source("ip-api.com", "error")

        try:
            # ── GreyNoise community ───────────────────────────────────────
            gn_url = f"https://api.greynoise.io/v3/community/{ip}"
            gn_h: dict = {}
            if GREYNOISE_KEY:
                gn_h["key"] = GREYNOISE_KEY
            st2, gn = await http.get(gn_url, headers=gn_h, as_json=True, timeout_s=8)
            if st2 == 200 and isinstance(gn, dict):
                finding["greynoise"] = {
                    "noise": gn.get("noise", False),       # Sends unwanted traffic
                    "riot": gn.get("riot", False),          # Known legitimate service
                    "classification": gn.get("classification"),  # "malicious"/"benign"/"unknown"
                    "name": gn.get("name"),
                    "link": gn.get("link"),
                }
                mark_source("GreyNoise", "ok", gn_url)
            elif st2 == 404:
                # IP unknown to GreyNoise — no signal
                finding["greynoise"]["classification"] = "unknown"
                mark_source("GreyNoise", "ok", gn_url)
        except Exception:
            mark_source("GreyNoise", "error")

        R["ip_intel"]["findings"].append(finding)

        geo = finding.get("geo", {})
        gn = finding.get("greynoise", {})
        loc = f"{geo.get('city') or '?'}, {geo.get('country') or '?'}"
        isp = geo.get("isp") or ""
        flags = []
        if geo.get("proxy"):
            flags.append("VPN/Proxy")
        if geo.get("hosting"):
            flags.append("Hosting/Datacenter")
        if gn.get("noise"):
            flags.append("⚠️ Internet scanner/botnet")
        if gn.get("riot"):
            flags.append("Known service (RIOT)")
        if gn.get("classification") == "malicious":
            flags.append("🔴 GreyNoise: MALICIOUS")
        flag_str = " | ".join(flags) if flags else "No reputation issue"
        Status.ok(f"IP-Intel — {ip}: {loc} — {isp} — {flag_str}")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 14/15/16 — Domain intelligence (when domains are found)
# ═════════════════════════════════════════════════════════════════════════════
async def mod_domain_intel(http, R):
    domains = []
    for d in R["wayback"]["domains"]:
        dom = d["domain"]
        if dom and "." in dom and "archive.org" not in dom:
            domains.append(dom)
    domains = list(dict.fromkeys(domains))[:3]
    if not domains:
        return
    R["dns"]["ok"] = True
    R["crtsh"]["ok"] = True
    for dom in domains:
        # SecurityTrails (with key)
        if SECURITYTRAILS_KEY:
            try:
                url = f"https://api.securitytrails.com/v1/history/{dom}/dns/a"
                st, data = await http.get(url, headers={"apikey": SECURITYTRAILS_KEY}, as_json=True)
                if st == 200 and isinstance(data, dict):
                    ips = []
                    for rec in data.get("records", []):
                        for v in rec.get("values", []):
                            if v.get("ip"):
                                ips.append(v["ip"])
                    R["dns"]["domains"].setdefault(dom, {})["securitytrails_ips"] = list(dict.fromkeys(ips))[:10]
                mark_source("SecurityTrails", "ok", url)
            except Exception:
                mark_source("SecurityTrails", "timeout")
        # ViewDNS Reverse-IP (no key required)
        try:
            url = f"https://viewdns.info/reverseip/?host={dom}&output=json"
            st, data = await http.get(url, as_json=True)
            if st == 200 and isinstance(data, dict):
                resp = data.get("response", {})
                doms = [d.get("name") for d in resp.get("domains", []) if d.get("name")]
                if doms:
                    R["dns"]["domains"].setdefault(dom, {})["reverse_ip"] = doms[:15]
                mark_source("ViewDNS", "ok", url)
        except Exception:
            pass
        # crt.sh certificate transparency
        try:
            url = f"https://crt.sh/?q={dom}&output=json"
            st, data = await http.get(url, as_json=True)
            if st == 200 and isinstance(data, list):
                subs = set()
                for row in data:
                    for nm in (row.get("name_value", "") or "").split("\n"):
                        if nm.strip():
                            subs.add(nm.strip())
                if subs:
                    R["crtsh"]["subdomains"].append({"domain": dom, "subdomains": sorted(subs)[:20]})
                mark_source("crt.sh", "ok", url)
        except Exception:
            pass


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 18 — DuckDuckGo PDF / document search
# ═════════════════════════════════════════════════════════════════════════════
async def mod_ddg_pdf(addr, http, R):
    R["ddg_pdf"]["ok"] = True
    findings = []
    seen = set()
    pdf_headers = {"User-Agent": _SP_BROWSER_UA, "Accept-Language": "en-US,en;q=0.5"}

    # Strategy 1: Startpage PDF search
    try:
        q = f'"{addr}" filetype:pdf'
        sp_url = f"https://www.startpage.com/search?q={quote(q)}&num=20"
        st, html = await http.get(sp_url, headers=pdf_headers, as_text=True)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for result in soup.select(".result"):
                title_a = result.select_one(
                    "a.result-title, a[data-testid='gl-title-link']"
                )
                if not title_a:
                    continue
                real_url = title_a.get("href", "")
                if real_url in seen:
                    continue
                seen.add(real_url)
                title = title_a.get_text(" ", strip=True)
                full_text = result.get_text(" ", strip=True)
                snip_m = re.search(
                    r'\.\.\.\s*(.*?)(?:\s*Visit in Anonymous View.*)?$',
                    full_text, re.DOTALL
                )
                ctx = snippet(snip_m.group(1).strip() if snip_m else "", 300)
                findings.append({"title": title, "url": real_url, "context": ctx})
    except Exception:
        pass

    # Strategy 2: DDG HTML (fallback)
    if not findings:
        for q in [f'"{addr}" filetype:pdf',
                  f'"{addr}" (scribd.com OR docdroid.net OR academia.edu)']:
            try:
                ddg_url = f"https://html.duckduckgo.com/html/?q={quote(q)}"
                st, html = await http.get(ddg_url, headers=pdf_headers, as_text=True)
                if st == 200 and html:
                    soup = BeautifulSoup(html, "lxml")
                    for div in soup.select("div.result"):
                        a_el = div.select_one("a.result__a")
                        snip_el = div.select_one("a.result__snippet")
                        if not a_el:
                            continue
                        href = a_el.get("href", "")
                        m = re.search(r'[?&]uddg=([^&]+)', href)
                        real_url = urllib_unquote(m.group(1)) if m else href
                        if real_url in seen:
                            continue
                        seen.add(real_url)
                        title = a_el.get_text(" ", strip=True)
                        ctx = snip_el.get_text(" ", strip=True) if snip_el else ""
                        findings.append({"title": title, "url": real_url,
                                         "context": snippet(ctx, 300)})
                if findings:
                    break
            except Exception:
                pass

    R["ddg_pdf"]["findings"] = findings
    n = len(findings)
    if n:
        mark_source("DDG (PDF/Dok.)", "ok")
        Status.hit(f"PDF search — {n} results")
    else:
        mark_source("DDG (PDF/Dok.)", "empty")
        Status.ok("PDF search — No results")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 19 — Twitter/X via Nitter (public instances, no API key)
# ═════════════════════════════════════════════════════════════════════════════
_NITTER_INSTANCES = [
    # Primary instances (frequently reachable)
    "https://nitter.privacydev.net",
    "https://nitter.poast.org",
    "https://nitter.tiekoetter.com",
    "https://nitter.foss.wtf",
    "https://nitter.it",
    "https://nitter.nl",
    # Backup instances
    "https://nitter.net",
    "https://nitter.cz",
    "https://nitter.1d4.us",
    "https://nitter.kavin.rocks",
    "https://nitter.unixfox.eu",
    "https://nitter.rawbit.ninja",
    "https://nitter.mint.lgbt",
    "https://nitter.eu",
]


async def mod_nitter(addr, http, R):
    """
    Twitter/X search without an API key.
    Strategy 1: Nitter instances (public Twitter mirrors)
    Strategy 2: Startpage site:twitter.com (Google index, no bot block)
    """
    R["nitter"]["ok"] = True
    findings = []
    tw_headers = {"User-Agent": _SP_BROWSER_UA, "Accept-Language": "en-US,en;q=0.5"}

    # ── Strategy 1: Nitter instances ─────────────────────────────────────────
    for base in _NITTER_INSTANCES:
        try:
            url = f"{base}/search?q={quote(addr)}&f=tweets"
            st, html = await http.get(url, headers=tw_headers, as_text=True)
            if st != 200 or not html or len(html) < 500:
                continue
            # Detect Nitter error pages / rate-limit pages
            lower = html.lower()
            if any(k in lower for k in ("rate limit", "instance error", "503", "bad gateway",
                                         "request blocked", "enable javascript")):
                continue
            soup = BeautifulSoup(html, "lxml")
            items = soup.select("div.timeline-item")
            if not items:
                # Page is running but no results → do not search further
                mark_source("Twitter (Nitter)", "empty", url)
                break
            for item in items:
                author_el = item.select_one("a.username")
                content_el = item.select_one("div.tweet-content")
                link_el = item.select_one("a.tweet-link")
                date_el = item.select_one("span.tweet-date a")
                if not content_el:
                    continue
                ctx = content_el.get_text(" ", strip=True)
                username = (author_el.get_text("", strip=True) if author_el else "?").lstrip("@")
                tweet_path = link_el.get("href", "") if link_el else ""
                tweet_url = "https://twitter.com" + tweet_path if tweet_path else ""
                is_rt = bool(item.select_one("div.retweet-header"))
                is_qt = bool(item.select_one("div.quote"))
                tweet_type = "RT" if is_rt else ("QT" if is_qt else "Tweet")
                findings.append({
                    "username": username,
                    "context": snippet(ctx, 300),
                    "url": tweet_url,
                    "date": date_el.get("title", "") if date_el else "",
                    "type": tweet_type,
                })
            mark_source("Twitter (Nitter)", "ok", url)
            Status.hit(f"Twitter/Nitter — {len(findings)} tweet(s)")
            break
        except Exception:
            continue

    # ── Strategy 2: Startpage site:twitter.com ───────────────────────────────
    # Reliable fallback when all Nitter instances are down.
    if not findings and SOURCE_STATUS.get("Twitter (Nitter)", ("empty",))[0] != "ok":
        try:
            q = f'site:twitter.com "{addr}"'
            sp_url = f"https://www.startpage.com/search?q={quote(q)}&num=20"
            st, html = await http.get(sp_url, headers=tw_headers, as_text=True)
            if st == 200 and html:
                soup = BeautifulSoup(html, "lxml")
                for result in soup.select(".result"):
                    title_a = result.select_one(
                        "a.result-title, a[data-testid='gl-title-link']"
                    )
                    if not title_a:
                        continue
                    real_url = title_a.get("href", "")
                    if "twitter.com" not in real_url:
                        continue
                    # Only real tweet URLs (not profile/search)
                    u_m = re.search(r'twitter\.com/([^/\?#]+)/status/(\d+)', real_url)
                    if not u_m:
                        continue
                    username = u_m.group(1)
                    full_text = result.get_text(" ", strip=True)
                    snip_m = re.search(
                        r'\.\.\.\s*(.*?)(?:\s*Visit in Anonymous View.*)?$',
                        full_text, re.DOTALL
                    )
                    ctx = snippet(snip_m.group(1).strip() if snip_m else "", 300)
                    date_m = re.search(r'(\d{1,2}\s+\w{3,9}\s+\d{4})', full_text)
                    findings.append({
                        "username": username,
                        "context": ctx,
                        "url": real_url,
                        "date": date_m.group(1) if date_m else "",
                        "type": "Tweet (Startpage)",
                    })
            if findings:
                mark_source("Twitter (Nitter)", "ok", sp_url)
                Status.hit(f"Twitter — {len(findings)} tweet(s) via Startpage")
        except Exception:
            pass

    if "Twitter (Nitter)" not in SOURCE_STATUS:
        mark_source("Twitter (Nitter)", "timeout")
    R["nitter"]["findings"] = findings
    if not findings:
        Status.ok("Twitter/Nitter — No results")


# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 20 — Clearnet intext web search (Webmention Finder)
# ═════════════════════════════════════════════════════════════════════════════
# Sources: DuckDuckGo HTML · Startpage · Bing
# Each result is verified (fetch page + check address in page text).
# Only confirmed results are included in the report.
# ─────────────────────────────────────────────────────────────────────────────

_WM_SKIP_DOMAINS = (
    # Skip services already covered by dedicated modules
    "reddit.com", "github.com", "twitter.com", "x.com",
    "nitter.", "bitcointalk.org",
    "blockchain.com", "blockchair.com", "mempool.space",
    "btcabuse.com", "walletexplorer.com", "bitcoinwhoswho.com",
    "ahmia.fi", "darksearch.io", "onionsearchengine.com",
    "blockchain.info", "bitinfocharts.com",
)


def _wm_skip(url: str) -> bool:
    """True → URL belongs to an already covered service → skip."""
    u = url.lower()
    return any(d in u for d in _WM_SKIP_DOMAINS)


def _extract_context(html_text: str, addr: str, window: int = 200) -> str:
    """Extracts readable context around the first occurrence of `addr` in HTML."""
    idx = html_text.find(addr)
    if idx < 0:
        return ""
    start = max(0, idx - window)
    end = min(len(html_text), idx + len(addr) + window)
    raw = html_text[start:end]
    # Remove HTML tags and excess whitespace
    clean = re.sub(r"<[^>]+>", " ", raw)
    clean = re.sub(r"&[a-z#0-9]+;", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean


async def _wm_verify(finding: dict, addr: str, http, headers: dict) -> None:
    """
    Fetches the page and checks whether the BTC address actually appears.
    Sets finding['verified'] = True and fills finding['context'] with surrounding text.
    """
    try:
        st, html = await http.get(finding["url"], headers=headers,
                                  as_text=True, timeout_s=12)
        if st == 200 and html and addr in html:
            ctx = _extract_context(html, addr)
            finding["context"] = ctx or finding.get("context", "")
            finding["verified"] = True
    except Exception:
        pass


async def mod_webmention(addr, http, R):
    """
    Searches clearnet websites where the BTC address appears in the page text.
    Query: "<addr>" (exact match) via DuckDuckGo, Startpage, and Bing.
    Result: only pages where the address is actually verifiably present.
    """
    R["webmention"]["ok"] = True
    candidates: list[dict] = []
    seen_urls: set[str] = set()
    wm_h = {
        "User-Agent": _SP_BROWSER_UA,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "DNT": "1",
    }
    q = f'"{addr}"'

    # ── Strategy 1: DuckDuckGo HTML ──────────────────────────────────────────
    try:
        ddg_url = f"https://html.duckduckgo.com/html/?q={quote(q)}"
        st, html = await http.get(ddg_url, headers=wm_h, as_text=True, timeout_s=15)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for div in soup.select("div.result"):
                a_el = div.select_one("a.result__a")
                snip_el = div.select_one("a.result__snippet")
                if not a_el:
                    continue
                href = a_el.get("href", "")
                m = re.search(r"[?&]uddg=([^&]+)", href)
                real_url = urllib_unquote(m.group(1)) if m else href
                if not real_url or real_url in seen_urls or _wm_skip(real_url):
                    continue
                seen_urls.add(real_url)
                title = a_el.get_text(" ", strip=True)
                ctx = snip_el.get_text(" ", strip=True) if snip_el else ""
                candidates.append({
                    "title": title,
                    "url": real_url,
                    "context": snippet(ctx, 300),
                    "source": "DuckDuckGo",
                    "verified": addr in ctx,
                })
    except Exception:
        pass

    # ── Strategy 2: Startpage (Google proxy) ─────────────────────────────────
    try:
        sp_url = f"https://www.startpage.com/search?q={quote(q)}&num=20"
        st, html = await http.get(sp_url, headers=wm_h, as_text=True, timeout_s=15)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for result in soup.select(".result, .w-gl__result, [data-testid='result']"):
                title_a = result.select_one(
                    "a.result-title, a[data-testid='gl-title-link'], h3 a, a.ab_title"
                )
                if not title_a:
                    continue
                real_url = title_a.get("href", "")
                if not real_url or real_url.startswith("/") or real_url in seen_urls:
                    continue
                if _wm_skip(real_url):
                    continue
                seen_urls.add(real_url)
                title = title_a.get_text(" ", strip=True)
                snip_el = result.select_one(
                    "p.result-description, .result-snippet, .result__body, p"
                )
                ctx = snip_el.get_text(" ", strip=True) if snip_el else ""
                candidates.append({
                    "title": title,
                    "url": real_url,
                    "context": snippet(ctx, 300),
                    "source": "Startpage",
                    "verified": addr in ctx,
                })
    except Exception:
        pass

    # ── Strategy 3: Bing ─────────────────────────────────────────────────────
    try:
        bing_url = f"https://www.bing.com/search?q={quote(q)}&count=20"
        st, html = await http.get(bing_url, headers=wm_h, as_text=True, timeout_s=15)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for li in soup.select("li.b_algo"):
                a_el = li.select_one("h2 a")
                if not a_el:
                    continue
                real_url = a_el.get("href", "")
                if not real_url or real_url in seen_urls or _wm_skip(real_url):
                    continue
                seen_urls.add(real_url)
                title = a_el.get_text(" ", strip=True)
                snip_el = li.select_one(
                    ".b_caption p, p.b_lineclamp2, p.b_lineclamp3, .b_paractl, .b_snippet"
                )
                ctx = snip_el.get_text(" ", strip=True) if snip_el else ""
                candidates.append({
                    "title": title,
                    "url": real_url,
                    "context": snippet(ctx, 300),
                    "source": "Bing",
                    "verified": addr in ctx,
                })
    except Exception:
        pass

    # ── Verification ─────────────────────────────────────────────────────────
    # Candidates whose snippet does NOT directly contain the address are fetched
    # and the complete HTML text is checked for the address.
    unverified = [c for c in candidates if not c["verified"]]
    if unverified:
        await asyncio.gather(
            *[_wm_verify(c, addr, http, wm_h) for c in unverified[:20]],
            return_exceptions=True,
        )

    # Keep only pages where the address actually appears
    verified = [c for c in candidates if c["verified"]]

    R["webmention"]["findings"] = verified
    R["webmention"]["found"] = bool(verified)
    n = len(verified)
    total_cands = len(candidates)
    if n:
        mark_source("Clearnet Web Search","ok")
        Status.hit(f"Clearnet web search — {n}/{total_cands} pages verified")
    else:
        mark_source("Clearnet Web Search","empty")
        Status.ok(f"Clearnet web search — 0/{total_cands} candidates verified")


# ═════════════════════════════════════════════════════════════════════════════
#  CROSS-SOURCE CORRELATION
# ═════════════════════════════════════════════════════════════════════════════
def _levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def correlate_identities(R):
    identities = defaultdict(list)
    sources = {
        "GitHub": [(f.get("owner"), f.get("url")) for f in R["github"]["findings"]],
        "Reddit": [(f.get("username"), f.get("url")) for f in R["reddit"]["findings"]],
        "BitcoinTalk": [(f.get("username"), f.get("url")) for f in R["bitcointalk"]["findings"]],
        "PGP": [(f.get("email"), f.get("url")) for f in R["pgp"]["findings"]],
    }
    for source, items in sources.items():
        for username, url in items:
            if username:
                identities[username].append({"source": source, "url": url})
    multi = {u: s for u, s in identities.items() if len(s) > 1}

    # Similar usernames (Levenshtein ≤ 2)
    similar = []
    names = list(identities.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            n1, n2 = names[i], names[j]
            if abs(len(n1) - len(n2)) <= 2 and _levenshtein(n1.lower(), n2.lower()) <= 2:
                similar.append((n1, n2))
    return dict(identities), multi, similar


# ═════════════════════════════════════════════════════════════════════════════
#  RISK SCORE
# ═════════════════════════════════════════════════════════════════════════════
def calculate_risk_score(R):
    score = 0
    factors = []
    if R["ofac"]["found"]:
        score += 100
        factors.append(("OFAC Sanctions List", +100, "critical"))
    if R["ransomwhere"]["found"]:
        score += 75
        factors.append(("Ransomware Database (Ransomwhere)", +75, "critical"))
    rc = len(R["btcabuse"]["reports"])
    if rc > 0:
        b = min(30 + rc * 5, 60)
        score += b
        factors.append((f"BTCAbuse ({rc} reports)", +b, "high"))
    if R["cryptoscamdb"]["found"]:
        score += 40
        factors.append(("CryptoScamDB", +40, "high"))
    if R["ahmia"]["found"]:
        score += 30
        factors.append(("Darknet Mention (DarkSearch/Ahmia)", +30, "medium"))
    if R["blockchain"]["mixing_indicator"]:
        score += 15
        factors.append(("Mixing Indicator (UTXO Pattern)", +15, "low"))
    if R["walletexplorer"]["is_exchange"]:
        score -= 20
        factors.append(("Known Exchange Wallet", -20, "positive"))
    if R["github"]["is_open_source_donation"]:
        score -= 10
        factors.append(("Open-Source Donation Address", -10, "positive"))

    score = max(0, min(100, score))
    if score <= 20:
        category = "Low / Unknown"
    elif score <= 50:
        category = "Medium / Worth Checking"
    elif score <= 75:
        category = "Elevated / Suspicious"
    else:
        category = "Critical / Reported"
    return score, category, factors


# ═════════════════════════════════════════════════════════════════════════════
#  TIMELINE
# ═════════════════════════════════════════════════════════════════════════════
def build_timeline(R):
    events = []

    def add(date, event, source, url=""):
        if date:
            events.append({"date": str(date)[:10], "event": event,
                           "source": source, "url": url})

    bc = R["blockchain"]
    first_label = "First On-Chain Transaction"
    if bc["first_tx_approx"]:
        first_label += " (approximate — true start may be older)"
    add(bc["first_tx"], first_label, "blockchain")
    add(bc["last_tx"], "Last On-Chain Transaction", "blockchain")
    for d in R["wayback"]["domains"]:
        add(d["first"], f"First web mention: {d['domain']}", "wayback", d["wayback"])
    for f in R["reddit"]["findings"]:
        add(f.get("date"), f"Reddit post in r/{f.get('subreddit')}", "reddit", f.get("url"))
    for f in R["pastebin"]["findings"]:
        d = ts_to_date(f.get("date")) if str(f.get("date", "")).isdigit() else f.get("date")
        add(d, f"Pastebin entry {f.get('id')}", "pastebin", f.get("url"))
    events.sort(key=lambda x: x["date"])
    return events


def _mermaid_tx_graph(addr: str, tg: dict) -> str:
    """Generate a Mermaid LR flowchart for the 1-hop transaction graph."""
    lines = ["```mermaid", "graph LR"]
    short = lambda a: (a[:10] + "…") if len(a) > 12 else a
    target_id = "TARGET"

    senders = sorted(
        [n for n in tg.get("nodes", []) if n.get("type") == "sender"],
        key=lambda x: -x.get("total_sent", 0)
    )[:8]
    receivers = sorted(
        [n for n in tg.get("nodes", []) if n.get("type") == "receiver"],
        key=lambda x: -x.get("total_received", 0)
    )[:8]

    # Target node
    target_label = short(addr)
    if tg.get("self_entity"):
        target_label = tg["self_entity"]
    lines.append(f'    {target_id}["{target_label}\\nTARGET"]')
    lines.append(f"    style {target_id} fill:#c0813a,stroke:#8a5a1e,color:#fff")

    for i, n in enumerate(senders):
        sid = f"S{i}"
        label = n.get("exchange") or short(n["addr"])
        amt = n.get("total_sent", 0)
        lines.append(f'    {sid}["{label}"] -->|"{amt:.3f} BTC"| {target_id}')
        if n.get("exchange"):
            lines.append(f"    style {sid} fill:#2563eb,stroke:#1d4ed8,color:#fff")

    for i, n in enumerate(receivers):
        rid = f"R{i}"
        label = n.get("exchange") or short(n["addr"])
        amt = n.get("total_received", 0)
        lines.append(f'    {target_id} -->|"{amt:.3f} BTC"| {rid}["{label}"]')
        if n.get("exchange"):
            lines.append(f"    style {rid} fill:#15803d,stroke:#166534,color:#fff")

    lines.append("```")
    return "\n".join(lines)


# ═════════════════════════════════════════════════════════════════════════════
#  REPORT RENDERING
# ═════════════════════════════════════════════════════════════════════════════
def render_report(addr, addr_type, R, score, category, factors,
                  identities, multi, similar, timeline, duration):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    report_id = hashlib.sha1(addr.encode()).hexdigest()[:8].upper()
    bc = R["blockchain"]
    dorks = google_dorks(addr)
    L = []
    A = L.append

    A("# Bitcoin OSINT Intelligence Report\n")
    A(f"**Address:** `{addr}`  ")
    A(f"**Network:** Bitcoin ({addr_type})  ")
    A(f"**Generated:** {now} UTC  ")
    A(f"**Analysis Duration:** {duration:.1f}s  \n")
    A("---\n")

    # Risk Assessment
    A("## Risk Assessment\n")
    factor_short = ", ".join(f[0] for f in factors) if factors else "No risk factors detected"
    A("| | |")
    A("|---|---|")
    A(f"| **Risk Score** | {score} / 100 — {category} |")
    A(f"| **Factors** | {md_escape(factor_short)} |\n")
    if factors:
        A("### Score Factors\n")
        A("| Factor | Points | Level |")
        A("|---|---|---|")
        for name, pts, level in factors:
            A(f"| {md_escape(name)} | {pts:+d} | {level} |")
        A("")
    A("---\n")

    # On-Chain Profile
    A("## On-Chain Profile\n")
    A("| Metric | Value | Source |")
    A("|---|---|---|")
    A(f"| Total Received | {bc['received']} BTC | Blockchain.com |")
    A(f"| Total Sent | {bc['sent']} BTC | Blockchain.com |")
    A(f"| Current Balance | {bc['balance']} BTC | Mempool.space |")
    A(f"| Transactions | {bc['n_tx']} | Mempool.space |")
    first_disp = bc['first_tx'] or 'n/a'
    if bc['first_tx_approx'] and bc['first_tx']:
        first_disp += " (≈ only most recent TXs captured, true start may be older)"
    A(f"| First Transaction | {first_disp} | Blockchair / Blockchain.com |")
    A(f"| Last Transaction | {bc['last_tx'] or 'n/a'} | Mempool.space |")
    A(f"| Address Type | {bc['addr_type'] or addr_type} | Blockchair |")
    A(f"| UTXO Count | {bc['utxo_count'] if bc['utxo_count'] is not None else 'n/a'} | Mempool.space |\n")

    # Transaction flow
    if bc["top_senders"] or bc["top_receivers"]:
        A("### Transaction Flow (Top 5)\n")
        A("```")
        A(_flow_diagram(addr, bc["top_senders"], bc["top_receivers"]))
        A("```\n")
    A(f"→ [Interactive Graph on Mempool.space](https://mempool.space/address/{addr})  ")
    A(f"→ [UTXO Visualization on OXT.me](https://oxt.me/address/{addr})\n")
    A("---\n")

    # Entity
    ent = R["entity"]
    if ent["self"] or ent["flow_hits"]:
        A("## Entity / Wallet Label\n")
        if ent["self"]:
            e = ent["self"]
            A(f"Address `{addr}` likely belongs to: "
              f"**{e.get('name')}** ({e.get('type')}) — Confidence: {e.get('confidence', '?')}\n")
        for hit in ent["flow_hits"]:
            A(f"- Related address `{hit['address']}` → **{hit.get('name')}** ({hit.get('type')})")
        A("\n---\n")

    # Web mentions
    web_sections = []
    if R["github"]["findings"]:
        gh = [f"### GitHub — {len(R['github']['findings'])} results\n"]
        for f in R["github"]["findings"]:
            repo = f.get("repo") or "?"
            path_f = f.get("path") or "?"
            author = f.get("author") or ""
            ctx = f.get("context") or ""
            url = f.get("url") or f"https://github.com/{repo}"
            gh.append(f"**{repo}** — `{path_f}`")
            if author:
                gh.append(f"Commit author: {author}")
            if ctx:
                gh.append("```")
                gh.append(ctx[:300])
                gh.append("```")
            gh.append(f"→ {url}")
            gh.append("")
        gh.append(f"→ [View all GitHub results](https://github.com/search?q={quote(addr)}&type=code)")
        web_sections.append("\n".join(gh))
    if R["reddit"]["findings"]:
        rd = [f"### Reddit — {len(R['reddit']['findings'])} results\n"]
        for f in R["reddit"]["findings"][:15]:
            who = f.get("username") or "Unknown"
            sub = f.get("subreddit") or "?"
            when = f.get("date") or "?"
            sc = f.get("score", 0)
            title = f.get("title") or ""
            ctx = f.get("context") or ""
            url = f.get("url") or ""
            rd.append(f'User **u/{who}** posted in **r/{sub}** on {when} (Score: {sc}):')
            if title and title != "(comment)":
                rd.append(f'> **{md_escape(title[:120])}**')
            if ctx:
                rd.append(f'> {md_escape(ctx[:300])}')
            if url:
                rd.append(f'URL: {url}')
            rd.append("")
        rd.append(f"→ [More Reddit results via Google]({dorks['reddit']})")
        web_sections.append("\n".join(rd))
    if R["bitcointalk"]["findings"]:
        bt = [f"### BitcoinTalk — {len(R['bitcointalk']['findings'])} results\n"]
        for f in R["bitcointalk"]["findings"]:
            title = f.get("title") or "?"
            url = f.get("url") or ""
            who = f.get("username")
            when = f.get("date")
            ctx = f.get("context") or ""
            line = f'Thread: **{md_escape(title[:120])}**'
            if who:
                line += f" · u/{who}"
            if when:
                line += f" ({when})"
            bt.append(line)
            if ctx:
                bt.append(f'> {md_escape(ctx[:300])}')
            if url:
                bt.append(f"URL: {url}")
            bt.append("")
        bt.append(f"→ [More BitcoinTalk results via Google]({dorks['bitcointalk']})")
        web_sections.append("\n".join(bt))
    if R["pastebin"]["findings"]:
        pb = [f"### Pastebin — {len(R['pastebin']['findings'])} results\n"]
        for f in R["pastebin"]["findings"]:
            d = ts_to_date(f["date"]) if str(f.get("date", "")).isdigit() else f.get("date")
            pb.append(f"Paste **{f['id']}** from {d or '?'}:")
            if f.get("context"):
                pb.append(f'> {md_escape(f["context"][:300])}')
            pb.append(f"URL: {f['url']}")
            pb.append(f"Archiv: {f['archive']}")
            pb.append("")
        web_sections.append("\n".join(pb))
    if R["ddg_pdf"]["findings"]:
        pdf_lines = [f"### PDFs & Documents — {len(R['ddg_pdf']['findings'])} results\n"]
        for f in R["ddg_pdf"]["findings"]:
            pdf_lines.append(f"**{md_escape(f.get('title', '?')[:120])}**")
            if f.get("context"):
                pdf_lines.append(f'> {md_escape(f["context"])}')
            if f.get("url"):
                pdf_lines.append(f"URL: {f['url']}")
            pdf_lines.append("")
        pdf_lines.append(f"→ [Search all PDFs via Google]({dorks['pdf']})")
        web_sections.append("\n".join(pdf_lines))

    # Twitter/X via Nitter (only show if results found)
    if R["nitter"]["findings"]:
        tw_lines = [f"### Twitter/X — {len(R['nitter']['findings'])} tweets\n"]
        for f in R["nitter"]["findings"]:
            who = f.get("username") or "?"
            when = f.get("date") or "?"
            ctx = f.get("context") or ""
            url = f.get("url") or ""
            ttype = f.get("type") or "Tweet"
            badge = f" `[{ttype}]`" if ttype not in ("Tweet", "") else ""
            tw_lines.append(f"**@{who}** ({when}){badge}:")
            if ctx:
                tw_lines.append(f'> {md_escape(ctx)}')
            if url:
                tw_lines.append(f"URL: {url}")
            tw_lines.append("")
        tw_lines.append(f"→ [Search Twitter via Google]({dorks['twitter']})")
        web_sections.append("\n".join(tw_lines))

    if web_sections:
        A("## Web Mentions\n")
        A("\n\n".join(web_sections))
        A("\n---\n")

    # ── Clearnet intext web search ────────────────────────────────────────────
    wm_findings = R["webmention"]["findings"]
    q_enc = quote(f'"{addr}"')
    if wm_findings:
        A("## Clearnet Web Search\n")
        A(f"Found on **{len(wm_findings)} website(s)** (address verified in page text):\n")
        # Sort by source for clarity
        by_src: dict[str, list] = {}
        for f in wm_findings:
            by_src.setdefault(f.get("source", "?"), []).append(f)
        for src, items in by_src.items():
            A(f"**Found via {src} ({len(items)} results):**\n")
            for f in items:
                title = md_escape((f.get("title") or "(No title)")[:120])
                url = f.get("url") or ""
                ctx = f.get("context") or ""
                A(f"- **[{title}]({url})**")
                if ctx:
                    # Highlight address in context
                    ctx_md = md_escape(ctx[:400])
                    A(f"  > {ctx_md}")
                A(f"  {url}")
                A("")
        A(f"→ [DuckDuckGo](https://html.duckduckgo.com/html/?q={q_enc})  ")
        A(f"→ [Bing](https://www.bing.com/search?q={q_enc})  ")
        A(f"→ [Startpage](https://www.startpage.com/search?q={q_enc})\n")
        A("---\n")

    # Historical web presence
    if R["wayback"]["domains"]:
        A("## Historical Web Presence\n")
        A("| Domain | First Mention | Last Mention | Reachable Today | Wayback Link |")
        A("|--------|----------------|-----------------|-----------------|--------------|")
        for d in R["wayback"]["domains"]:
            reach = "Online" if d["active"] else "Offline"
            A(f"| {md_escape(d['domain'])} | {d['first']} | {d['last']} | {reach} | "
              f"[View Snapshot]({d['wayback']}) |")
        A("\n---\n")

    # Identity traces
    if identities:
        A("## Identity Correlation\n")
        A("| Username / Identity | Sources | Cross-Source | Links |")
        A("|---|---|---|---|")
        for name, occ in identities.items():
            srcs = ", ".join(o["source"] for o in occ)
            cross = "Multi-source" if name in multi else "—"
            links = " ".join(f"[{o['source']}]({o['url']})" for o in occ if o.get("url"))
            A(f"| {md_escape(name)} | {srcs} | {cross} | {links} |")
        if similar:
            A("\n**Similar usernames (possibly the same person):**\n")
            for n1, n2 in similar:
                A(f"- `{n1}` ↔ `{n2}`")
        A("\n---\n")

    # Abuse databases
    abuse_blocks = []
    if R["btcabuse"]["reports"]:
        bl = ["### BTCAbuse\n"]
        for r in R["btcabuse"]["reports"]:
            bl.append(f"- **{r.get('date') or '?'}** · {r.get('category') or '?'}: {r.get('description')}")
        abuse_blocks.append("\n".join(bl))
    if R["ofac"]["found"]:
        abuse_blocks.append("### OFAC SDN List\n\n**CONFIRMED: This address is on the OFAC sanctions list.**")
    if R["ransomwhere"]["found"]:
        fams = ", ".join({e.get("family", "?") for e in R["ransomwhere"]["entries"]})
        abuse_blocks.append(f"### Ransomwhere\n\n**Ransomware address confirmed.** Family/Families: {fams}")
    if R["cryptoscamdb"]["found"]:
        cb = ["### CryptoScamDB\n"]
        for e in R["cryptoscamdb"]["entries"]:
            cb.append(f"- **{e.get('name')}** ({e.get('type')}) {e.get('url') or ''}")
        abuse_blocks.append("\n".join(cb))
    if abuse_blocks:
        A("## Abuse Databases\n")
        A("\n\n".join(abuse_blocks))
        A("\n---\n")

    # Darknet Mentions
    dw_has_findings = R["ahmia"]["found"] or bool((R.get("darkweb_deep") or {}).get("findings"))
    if dw_has_findings:
        A("## Darknet Mentions\n")
        if R["ahmia"]["found"]:
            findings_by_src = {}
            for f in R["ahmia"]["findings"]:
                src = f.get("source", "Unknown")
                findings_by_src.setdefault(src, []).append(f)
            total_dark = len(R["ahmia"]["findings"])
            A(f"This address was found in **{total_dark}** publicly indexed "
              f"Tor service(s):\n")
            for src, items in findings_by_src.items():
                A(f"**Source: {src}** ({len(items)} results)\n")
                for f in items:
                    onion = f.get("onion") or "?"
                    title = f.get("title") or "(No title)"
                    ctx = f.get("context") or ""
                    A(f"- **{md_escape(title[:120])}**")
                    A(f"  Address: `{onion}`")
                    if ctx:
                        A(f"  > {md_escape(ctx[:300])}")
                    A("")
            A(f"→ [DarkSearch.io](https://darksearch.io/search?query={quote(addr)})  ")
            A(f"→ [Ahmia Search](https://ahmia.fi/search/?q={quote(addr)})  ")
            A(f"→ [OnionSearch](https://onionsearchengine.com/search.php?search={quote(addr)})\n")
        A("---\n")

    # Dark web deep results (Tor + clearnet)
    dwd = R.get("darkweb_deep") or {}
    if dwd.get("findings"):
        A("### Additional Dark Web Results\n")
        if dwd.get("tor_available"):
            A("Tor SOCKS5 active — .onion sources searched directly.\n")
        else:
            A("Tor not detected — clearnet dark web proxies used.\n")
        by_src_dw: dict = {}
        for f in dwd["findings"]:
            by_src_dw.setdefault(f.get("source", "Unknown"), []).append(f)
        for src, items in by_src_dw.items():
            A(f"**{src}** ({len(items)} result(s)):\n")
            for f in items[:5]:
                onion = f.get("onion") or "?"
                title = f.get("title") or "(No title)"
                ctx = f.get("context") or ""
                A(f"- **{md_escape(title[:100])}**")
                A(f"  Address: `{onion[:80]}`")
                if ctx:
                    A(f"  > {md_escape(ctx[:300])}")
                A("")
        A("---\n")

    # WalletExplorer cluster
    if R["walletexplorer"]["found"]:
        we = R["walletexplorer"]
        A("## Wallet Cluster (WalletExplorer)\n")
        A(f"**Cluster Label:** {we['label'] or we['wallet_id']}  ")
        if we["cluster"]:
            A(f"**Related Addresses in Cluster (Top {len(we['cluster'])}):**")
            for a in we["cluster"]:
                A(f"- `{a}`")
        A(f"→ [Full Cluster](https://www.walletexplorer.com/address/{addr})\n")
        A("---\n")

    # Transaction Graph & Exchange Attribution
    tg = R["tx_graph"]
    if tg["ok"] and tg.get("nodes"):
        A("## Transaction Graph\n")
        if tg.get("self_entity"):
            A(f"**Target entity (Blockchair/OXT):** `{tg['self_entity']}`\n")

        # Mermaid diagram (renders in GitHub, GitLab, Obsidian, HackMD, VS Code)
        A(_mermaid_tx_graph(addr, tg))
        A("")

        # Senders (nodes with type == sender)
        senders = [n for n in tg["nodes"] if n.get("type") == "sender"]
        receivers = [n for n in tg["nodes"] if n.get("type") == "receiver"]
        senders_sorted = sorted(senders, key=lambda x: -x.get("total_sent", 0))[:10]
        receivers_sorted = sorted(receivers, key=lambda x: -x.get("total_received", 0))[:10]

        if senders_sorted:
            A("### Senders → Target\n")
            A("| Address | BTC Sent | Exchange / Label |")
            A("|---|---|---|")
            for n in senders_sorted:
                exch = md_escape(n.get("exchange") or "Unknown")
                A(f"| `{n['addr']}` | {n.get('total_sent', 0):.4f} | {exch} |")
            A("")

        if receivers_sorted:
            A("### Target → Recipients\n")
            A("| Address | BTC Received | Exchange / Label |")
            A("|---|---|---|")
            for n in receivers_sorted:
                exch = md_escape(n.get("exchange") or "Unknown")
                A(f"| `{n['addr']}` | {n.get('total_received', 0):.4f} | {exch} |")
            A("")

        if tg.get("exchange_tags"):
            A("### Exchange Attribution\n")
            A("| Address | Exchange / Entity |")
            A("|---|---|")
            for nb_addr, label_v in tg["exchange_tags"].items():
                A(f"| `{nb_addr}` | **{md_escape(label_v)}** |")
            A("")

        if tg.get("co_cluster"):
            A("### Co-Spending Cluster (Same Wallet)\n")
            A("These addresses signed the same transaction inputs as the target → likely the **same controlling entity**:\n")
            for a in tg["co_cluster"][:15]:
                exch = _check_exchange(a)
                tag = f" → Exchange: **{exch}**" if exch else ""
                A(f"- `{a}`{tag}")
            A("")
        A("---\n")

    # PGP
    if R["pgp"]["findings"]:
        A("## PGP Keyserver\n")
        A("⚠️ The address appears in the UID of the following PGP keys — the other "
          "UIDs on the same key are possible secondary identities:\n")
        for f in R["pgp"]["findings"]:
            A(f"- **Email:** `{f['email']}`")
            if f.get("name"):
                A(f"  **Name:** {f['name']}")
            if f.get("created"):
                A(f"  **Key created:** {f['created']}")
            A(f"  → [View key]({f['url']})")
        A("\n---\n")

    # ── Data Breaches ─────────────────────────────────────────────────────────
    # Subsection A: HaveIBeenPwned
    if R["hibp"]["breaches"]:
        A("## Data Breaches\n")
        A("### HaveIBeenPwned (HIBP)\n")
        A("Associated email addresses found in the following data breaches:\n")
        for b in R["hibp"]["breaches"]:
            email_b = b.get("email", "?")
            name_b = b.get("name", "?")
            A(f"- `{email_b}` appears in data breach: **{name_b}**")
        A("")

    # Subsection B: XposedOrNot (740+ breaches, free)
    xon = R["xposedornot"]
    if xon["findings"] and any(f.get("breach_names") for f in xon["findings"]):
        A("### XposedOrNot (740+ Data Breaches)\n")
        for f in xon["findings"]:
            email_x = f.get("email", "?")
            names = f.get("breach_names", [])
            details = f.get("details", [])
            if names:
                A(f"**`{email_x}`** appears in **{len(names)} data breach(es):**\n")
                A(f"> Breach names: {', '.join(names[:20])}\n")
                if details:
                    A("**Breach details:**\n")
                    A("| Breach | Date | Affected Records | Data Types |")
                    A("|---|---|---|---|")
                    for d in details[:10]:
                        nm = md_escape(d.get("name") or "?")
                        dt = d.get("date") or "?"
                        rc = f"{d.get('records'):,}" if d.get("records") else "?"
                        types = md_escape((d.get("data_types") or "?")[:80])
                        A(f"| {nm} | {dt} | {rc} | {types} |")
                    A("")
                    if details[0].get("description"):
                        A(f"> {md_escape(details[0]['description'])}\n")
            else:
                pass
    if R["hibp"]["breaches"] or (xon["findings"] and any(f.get("breach_names") for f in xon["findings"])):
        A("---\n")

    # ── Domain intelligence ───────────────────────────────────────────────────
    if R["dns"]["domains"] or R["crtsh"]["subdomains"]:
        A("## Domain Intelligence\n")
        for dom, info in R["dns"]["domains"].items():
            A(f"**{dom}**")
            if info.get("reverse_ip"):
                A(f"- Reverse IP (other domains on same server): {', '.join(info['reverse_ip'])}")
            if info.get("securitytrails_ips"):
                A(f"- IP history: {', '.join(info['securitytrails_ips'])}")
        for c in R["crtsh"]["subdomains"]:
            A(f"**{c['domain']} — Subdomains (crt.sh):** {', '.join(c['subdomains'])}")
        A("\n---\n")

    # ── IP intelligence ───────────────────────────────────────────────────────
    ip_findings = R["ip_intel"]["findings"]
    if ip_findings:
        A("## IP Intelligence\n")
        A("*(Stage 3 — Geolocation via ip-api.com + reputation check via GreyNoise)*\n")
        A("| IP Address | Location | ISP/Org | Flags | GreyNoise |")
        A("|---|---|---|---|---|")
        for f in ip_findings:
            ip = f.get("ip", "?")
            geo = f.get("geo", {})
            gn = f.get("greynoise", {})
            loc = f"{geo.get('city') or '?'}, {geo.get('country') or '?'}"
            isp = md_escape((geo.get("isp") or geo.get("org") or "?")[:50])
            flags_list = []
            if geo.get("proxy"):
                flags_list.append("🔵 VPN/Proxy")
            if geo.get("hosting"):
                flags_list.append("🟡 Hosting")
            flags = " ".join(flags_list) or "—"
            gn_cls = gn.get("classification") or "?"
            gn_name = gn.get("name") or ""
            gn_warn = ""
            if gn.get("noise"):
                gn_warn = "⚠️ Scanner/Bot"
            elif gn.get("riot"):
                gn_warn = "RIOT (Legitimate)"
            elif gn_cls == "malicious":
                gn_warn = "🔴 MALICIOUS"
            else:
                gn_warn = gn_cls
            gn_cell = f"{gn_warn} {md_escape(gn_name)}".strip()
            link = gn.get("link") or f"https://www.shodan.io/host/{ip}"
            A(f"| [`{ip}`]({link}) | {loc} | {isp} | {flags} | {gn_cell} |")
        A("")
        # Detail block for suspicious IPs
        for f in ip_findings:
            gn = f.get("greynoise", {})
            geo = f.get("geo", {})
            if gn.get("noise") or gn.get("classification") == "malicious":
                ip = f.get("ip")
                A(f"**⚠️ Suspicious IP: `{ip}`**")
                A(f"- Location: {geo.get('city')}, {geo.get('country')} | Timezone: {geo.get('timezone')}")
                A(f"- ISP: {geo.get('isp')} | Org: {geo.get('org')}")
                A(f"- GreyNoise: Classification = **{gn.get('classification')}**"
                  f"{' — ' + gn.get('name') if gn.get('name') else ''}")
                if gn.get("link"):
                    A(f"  → [GreyNoise Details]({gn['link']})")
                A("")
        A("---\n")

    # Paste & Code Intelligence
    pi = R.get("paste_intel") or {}
    if pi.get("findings"):
        A("## Paste & Code Intelligence\n")
        A(f"Found **{len(pi['findings'])}** reference(s) in paste databases and code search:\n")
        by_source: dict = {}
        for f in pi["findings"]:
            by_source.setdefault(f["source"], []).append(f)
        for src, items in by_source.items():
            A(f"**{src}** ({len(items)} result(s)):\n")
            for f in items[:5]:
                A(f"- [{md_escape(f.get('title', '?')[:80])}]({f['url']})")
                if f.get("content"):
                    A(f"  > {md_escape(f['content'][:250])}")
            A("")
        A("---\n")

    # Extended multi-engine search
    es = R.get("extended_search") or {}
    if es.get("findings"):
        A("## Extended Search Results\n")
        A(f"**{len(es['findings'])}** additional finding(s) from extended search:\n")
        by_source_es: dict = {}
        for f in es["findings"]:
            by_source_es.setdefault(f["source"], []).append(f)
        for src, items in by_source_es.items():
            A(f"**{src}** ({len(items)}):\n")
            for f in items[:5]:
                A(f"- [{md_escape(f.get('title', '?')[:80])}]({f['url']})")
                if f.get("content"):
                    A(f"  > {md_escape(f['content'][:200])}")
            A("")
        A("---\n")

    # Email deep intelligence
    ei = R.get("email_intel") or {}
    if ei.get("findings"):
        A("## Email Deep Intelligence\n")
        for f in ei["findings"]:
            em = f.get("email", "?")
            er = f.get("emailrep") or {}
            A(f"### `{em}`\n")
            if er:
                rep = er.get("reputation") or "unknown"
                susp = "⚠️ **SUSPICIOUS**" if er.get("suspicious") else "✅ Clean"
                A(f"- **EmailRep.io:** Reputation = `{rep}` | {susp} | "
                  f"References: {er.get('references', 0)} | "
                  f"Credentials leaked: {'Yes ⚠️' if er.get('credentials_leaked') else 'No'} | "
                  f"Data breach: {'Yes ⚠️' if er.get('data_breach') else 'No'}")
                profs = er.get("profiles") or []
                if profs:
                    A(f"- **Platform profiles found:** {', '.join(profs[:8])}")
                if er.get("first_seen"):
                    A(f"- **First seen:** {er['first_seen']} | **Last seen:** {er.get('last_seen','?')}")
            comb = f.get("comb") or {}
            if comb.get("found"):
                A(f"- **COMB Breach DB (ProxyNova):** ⚠️ Found in {comb.get('count', 0)} credential combo entries")
                for sample in (comb.get("samples") or [])[:3]:
                    A(f"  > `{md_escape(sample)}`")
            hunter = f.get("hunter") or {}
            if hunter:
                A(f"- **Hunter.io:** Result = `{hunter.get('result')}` | "
                  f"Score = {hunter.get('score')} | "
                  f"Disposable = {hunter.get('disposable')} | "
                  f"Webmail = {hunter.get('webmail')}")
            A("")
        A("---\n")

    # Timeline
    if timeline:
        A("## Timeline\n")
        A("```")
        for ev in timeline:
            A(f"{ev['date']}  │  {ev['event']}  ({ev['source']})")
        A("```\n")
        A("---\n")

    # Additional research links (platforms without free API / login required)
    A("## Research Links\n")
    A("Platforms without a free API — manual search required:\n")
    A("| Platform | Link | Note |")
    A("|---|---|---|")
    A(f"| Telegram | [Search]({dorks['telegram']}) | No public API |")
    A(f"| Google — Donate pages | [Search]({dorks['donate']}) | Supplement to GitHub |")
    A(f"| Shodan | [Search](https://www.shodan.io/search?query={quote(addr)}) | API key required |")
    A(f"| IntelX | [Search](https://intelx.io/?s={quote(addr)}) | Account required |")
    A(f"| DeHashed | [Search](https://www.dehashed.com/search?query={quote(addr)}) | Account required |\n")
    A("---\n")

    # Sources
    ok_sources = sorted([name for name, (st, _url) in SOURCE_STATUS.items() if st == "ok"])
    if ok_sources:
        A("## Sources Queried\n")
        A("The following public data sources were successfully queried for this report:\n")
        for name in ok_sources:
            A(f"- {name}")
        A("")
    A("---\n")
    A("*This report was automatically generated. All data sourced from publicly available information.*  ")
    A("*All findings include direct links to the original source — please verify context independently.*  ")
    A(f"*Report-ID: BTC-{report_id}*")
    return "\n".join(L)


def _flow_diagram(addr, senders, receivers):
    short = lambda a: (a[:10] + "…") if len(a) > 12 else a
    lines = []
    s_lines = [f"[Sender: {short(a)} — {v:.4f} BTC]" for a, v in senders] or ["[No sender data]"]
    r_lines = [f"[Recipient: {short(a)} — {v:.4f} BTC]" for a, v in receivers] or ["[No recipient data]"]
    target = f"[{short(addr)}]"
    mid = max(len(s_lines), len(r_lines))
    for i in range(mid):
        left = s_lines[i] if i < len(s_lines) else " " * 30
        right = r_lines[i] if i < len(r_lines) else ""
        if i == mid // 2:
            lines.append(f"{left:<40} ──→  {target}  ──→  {right}")
        else:
            lines.append(f"{left:<40}                          {right}")
    return "\n".join(lines)


def google_dorks(addr):
    a = quote(f'"{addr}"')
    return {
        "reddit": f"https://www.google.com/search?q=site:reddit.com+{a}",
        "bitcointalk": f"https://www.google.com/search?q=site:bitcointalk.org+{a}",
        "twitter": f"https://www.google.com/search?q=site:twitter.com+{a}",
        "telegram": f"https://www.google.com/search?q=site:t.me+{a}",
        "pdf": f"https://www.google.com/search?q={a}+filetype:pdf",
        "donate": f"https://www.google.com/search?q={a}+inurl:donate",
    }


# ═════════════════════════════════════════════════════════════════════════════
#  MODUL 23 — Transaction Graph & Exchange Attribution
# ═════════════════════════════════════════════════════════════════════════════
# Known exchange cold-wallet addresses (curated from public blockchain analytics)
_KNOWN_EXCHANGE_ADDRS: dict = {
    "1NDyJtNTjmwk5xPNhjgAMu4HDHigtobu1s": "Binance",
    "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo": "Binance",
    "3LYJfcfHPXYJreMsASk2jkn69LWEYKzexb": "Binance",
    "1HBtApn8KWkTtLZSfkVeQTz9WQf7yGpqJ": "Binance",
    "1P5ZEDWTKTFGxQjZphgWPQUpe554WKDfHQ": "Coinbase",
    "3EX8uJGBDGMVBDTSyXyJfkQHrYqvFbzYBd": "Coinbase",
    "3Nxwenay9Z8Lc9JBiywExpnEFiLp6Afp8v": "Coinbase",
    "1Kr6QSydW9bFQG1mXiPNNu6WpJGmUa9i1g": "Bitfinex",
    "3JZq4atUahhuA9rLhXLMhhTo133J9rq8dw": "Bitfinex",
    "1BLNAKS82nQrSUBZPQRF8N9RFLfMBCCGTb": "Bitfinex",
    "3Cbq7aT1tY8kMxWLBkCwFa3oYNK7cDxZa4": "Kraken",
    "3M219KMOYBNRUmUdz7J8ZVJGX1g9hV8T7d": "Huobi",
    "1HVT2MsejZQhEYFp5Gn5yJeikzHMJDPeSQ": "Huobi",
    "3LQUu6tBBJchgSqbMSM8TuQy8Eo7vu5RmA": "OKX",
    "bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97": "Binance",
}

_EXCHANGE_PREFIXES: list = [
    ("Binance", ["1NDyJtN", "34xp4vR", "3LYJfcf", "1HBtApn", "3Nxwenq"]),
    ("Coinbase", ["1P5ZEDW", "3EX8uJG", "3Nxwena"]),
    ("Kraken",   ["3Cbq7aT", "3H5JTze"]),
    ("Bitfinex", ["3JZq4at", "1Kr6QSy", "1BLNAKS"]),
    ("Huobi",    ["1HVT2Ms", "3M219KM", "12mEGrK"]),
    ("OKX",      ["3LQUu6t", "1PE2sBi"]),
    ("Binance",  ["bc1qgdj"]),
]


def _check_exchange(addr_str: str) -> str | None:
    """Return exchange name if address is a known exchange wallet, else None."""
    if addr_str in _KNOWN_EXCHANGE_ADDRS:
        return _KNOWN_EXCHANGE_ADDRS[addr_str]
    for exchange, prefixes in _EXCHANGE_PREFIXES:
        for pfx in prefixes:
            if addr_str.startswith(pfx):
                return exchange
    return None


async def mod_tx_graph(addr, http, R):
    """Build 1-hop transaction graph with exchange attribution."""
    Status.run("Building transaction graph...")
    tg = R["tx_graph"]

    # Fetch recent TXs from Blockstream (free, no key)
    try:
        url = f"https://blockstream.info/api/address/{addr}/txs"
        st, txs = await http.get(url, as_json=True, timeout_s=20)
        if st != 200 or not isinstance(txs, list):
            mark_source("TxGraph/Blockstream", "error", url)
            return
    except Exception:
        mark_source("TxGraph/Blockstream", "error")
        return

    tg["ok"] = True
    nodes: dict = {}
    edges: list = []
    co_cluster_set: set = set()

    nodes[addr] = {
        "addr": addr, "label": "TARGET", "type": "target",
        "exchange": _check_exchange(addr),
        "total_received": 0.0, "total_sent": 0.0,
    }

    for tx in txs[:30]:
        txid = tx.get("txid", "")
        block_time = (tx.get("status") or {}).get("block_time")
        date_str = ts_to_date(block_time) if block_time else "?"

        vin = tx.get("vin") or []
        vout = tx.get("vout") or []

        # Collect all input addresses for this TX
        input_addrs = []
        for inp in vin:
            prevout = inp.get("prevout") or {}
            ia = prevout.get("scriptpubkey_address")
            if ia:
                input_addrs.append(ia)

        # Co-input heuristic: if TARGET is an input, all other inputs = same wallet
        if addr in input_addrs:
            for ia in input_addrs:
                if ia != addr:
                    co_cluster_set.add(ia)

        # Edges: inputs -> TARGET (when TARGET is in outputs)
        target_in_output = any(
            (o.get("scriptpubkey_address") == addr) for o in vout
        )
        if target_in_output:
            for inp in vin:
                prevout = inp.get("prevout") or {}
                ia = prevout.get("scriptpubkey_address")
                val = sat_to_btc(prevout.get("value", 0))
                if ia and ia != addr:
                    if ia not in nodes:
                        nodes[ia] = {
                            "addr": ia, "label": ia[:10] + "…", "type": "sender",
                            "exchange": _check_exchange(ia),
                            "total_received": 0.0, "total_sent": 0.0,
                        }
                    nodes[ia]["total_sent"] += val
                    nodes[addr]["total_received"] += val
                    edges.append({"from": ia, "to": addr, "amount": val,
                                  "txid": txid, "date": date_str})

        # Edges: TARGET -> outputs (when TARGET is an input)
        if addr in input_addrs:
            for out in vout:
                oa = out.get("scriptpubkey_address")
                val = sat_to_btc(out.get("value", 0))
                if oa and oa != addr:
                    if oa not in nodes:
                        nodes[oa] = {
                            "addr": oa, "label": oa[:10] + "…", "type": "receiver",
                            "exchange": _check_exchange(oa),
                            "total_received": 0.0, "total_sent": 0.0,
                        }
                    nodes[oa]["total_received"] += val
                    nodes[addr]["total_sent"] += val
                    edges.append({"from": addr, "to": oa, "amount": val,
                                  "txid": txid, "date": date_str})

    # WalletExplorer lookup for top-volume neighbors (exchange tagging)
    top_neighbors = sorted(
        [(a, n) for a, n in nodes.items() if a != addr],
        key=lambda x: -(x[1]["total_received"] + x[1]["total_sent"]),
    )[:8]

    exchange_tags: dict = {}
    for nb_addr, nb_info in top_neighbors:
        if nb_info.get("exchange"):
            exchange_tags[nb_addr] = nb_info["exchange"]
            nb_info["label"] = nb_info["exchange"]
            continue
        try:
            we_url = (f"https://www.walletexplorer.com/api/1/address"
                      f"?address={nb_addr}&caller=btc-osint")
            st2, we_data = await http.get(we_url, as_json=True, timeout_s=8)
            if st2 == 200 and isinstance(we_data, dict) and we_data.get("wallet_id"):
                label = we_data.get("label") or we_data.get("wallet_id", "")
                if label:
                    exchange_tags[nb_addr] = label
                    nodes[nb_addr]["exchange"] = label
                    nodes[nb_addr]["label"] = label[:20]
        except Exception:
            pass

    # Blockchair entity lookup for target address itself
    try:
        bc_url = f"https://api.blockchair.com/bitcoin/dashboards/address/{addr}"
        st3, bc_data = await http.get(bc_url, as_json=True, timeout_s=12)
        if st3 == 200 and isinstance(bc_data, dict):
            addr_info = ((bc_data.get("data") or {}).get(addr) or {}).get("address") or {}
            entity = addr_info.get("entity")
            if entity:
                tg["self_entity"] = entity
                nodes[addr]["exchange"] = entity
                nodes[addr]["label"] = f"TARGET ({entity})"
    except Exception:
        pass

    # Also check OXT.me for entity
    try:
        oxt_url = f"https://oxt.me/api/entity?address={addr}"
        st4, oxt_data = await http.get(oxt_url, as_json=True, timeout_s=8)
        if st4 == 200 and isinstance(oxt_data, dict) and not tg.get("self_entity"):
            entity = oxt_data.get("label") or oxt_data.get("name")
            if entity:
                tg["self_entity"] = entity
    except Exception:
        pass

    tg["nodes"] = list(nodes.values())
    tg["edges"] = edges[:200]
    tg["co_cluster"] = list(co_cluster_set)[:20]
    tg["exchange_tags"] = exchange_tags

    mark_source("TxGraph/Blockstream", "ok", url)
    Status.ok(f"Transaction graph: {len(nodes)} nodes, {len(edges)} edges, "
              f"{len(exchange_tags)} exchange/entity attributions")


# ═════════════════════════════════════════════════════════════════════════════
#  MODUL 24 — Paste & Code Intelligence
# ═════════════════════════════════════════════════════════════════════════════
async def mod_paste_intel(addr, http, R):
    """Search paste sites, URLScan.io, IntelX, grep.app, and Wayback CDX."""
    Status.run("Scanning paste databases & code search...")
    pi = R["paste_intel"]
    findings = []

    # 1. URLScan.io — pages scanned that contain this Bitcoin address
    try:
        urlscan_url = f'https://urlscan.io/api/v1/search/?q=page.text:"{addr}"&size=20'
        st, data = await http.get(urlscan_url, as_json=True, timeout_s=15)
        if st == 200 and isinstance(data, dict):
            for res in (data.get("results") or [])[:10]:
                task = res.get("task") or {}
                page = res.get("page") or {}
                url = task.get("url") or page.get("url") or ""
                domain = page.get("domain") or urlparse(url).netloc
                scan_date = (task.get("time") or "")[:10] or "?"
                if url:
                    findings.append({
                        "source": "URLScan.io",
                        "title": f"{domain} (scanned {scan_date})",
                        "content": f"Page URL was indexed by URLScan.io and contains the Bitcoin address",
                        "url": url,
                    })
            mark_source("URLScan.io", "ok" if any(f["source"] == "URLScan.io" for f in findings) else "empty", urlscan_url)
        else:
            mark_source("URLScan.io", "empty")
    except asyncio.TimeoutError:
        mark_source("URLScan.io", "timeout")
    except Exception:
        mark_source("URLScan.io", "error")

    # 2. psbdmp.ws — Pastebin dump search (free API)
    try:
        psbdmp_url = f"https://psbdmp.ws/api/search/{quote(addr)}"
        st, data = await http.get(psbdmp_url, as_json=True, timeout_s=12)
        if st == 200 and data:
            items = data if isinstance(data, list) else (data.get("data") or [])
            for item in (items or [])[:10]:
                pid = item.get("id") or item.get("key") or ""
                text = snippet(item.get("text") or item.get("content") or "", 200)
                if pid:
                    findings.append({
                        "source": "psbdmp.ws (Pastebin dump DB)",
                        "title": f"Pastebin paste ID: {pid}",
                        "content": text,
                        "url": f"https://pastebin.com/{pid}",
                    })
            mark_source("psbdmp.ws", "ok" if any(f["source"].startswith("psbdmp") for f in findings) else "empty", psbdmp_url)
        else:
            mark_source("psbdmp.ws", "empty")
    except asyncio.TimeoutError:
        mark_source("psbdmp.ws", "timeout")
    except Exception:
        mark_source("psbdmp.ws", "error")

    # 3. Wayback Machine CDX — historical paste archives
    try:
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=pastebin.com%2F*&output=json"
            f"&filter=statuscode:200"
            f"&filter=original:.*{addr}.*"
            f"&limit=10&fl=original,timestamp&collapse=original"
        )
        st, data = await http.get(cdx_url, as_json=True, timeout_s=18)
        if st == 200 and isinstance(data, list) and len(data) > 1:
            for row in data[1:11]:
                if len(row) >= 2:
                    original_url, ts = row[0], row[1]
                    date = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
                    findings.append({
                        "source": "Wayback Machine CDX",
                        "title": f"Archived paste from {date}",
                        "content": f"Pastebin URL archived by Wayback Machine on {date}",
                        "url": f"https://web.archive.org/web/{ts}/{original_url}",
                    })
            mark_source("Wayback CDX", "ok" if any(f["source"] == "Wayback Machine CDX" for f in findings) else "empty", cdx_url)
        else:
            mark_source("Wayback CDX", "empty")
    except asyncio.TimeoutError:
        mark_source("Wayback CDX", "timeout")
    except Exception:
        mark_source("Wayback CDX", "error")

    # 4. grep.app — code search across GitHub / GitLab / Bitbucket / etc.
    try:
        grep_url = f"https://grep.app/api/search?q={quote(addr)}&regexp=false"
        st, data = await http.get(grep_url, as_json=True, timeout_s=12)
        if st == 200 and isinstance(data, dict):
            hits = ((data.get("hits") or {}).get("hits")) or []
            for hit in hits[:8]:
                repo = (hit.get("repo") or {}).get("raw") or "?"
                file_path = (hit.get("file") or {}).get("raw") or "?"
                content_obj = hit.get("content") or {}
                snip_text = ""
                if isinstance(content_obj, dict):
                    snip_text = " ".join(
                        (v.get("snippet") or "") for v in content_obj.values()
                    )[:200]
                findings.append({
                    "source": "grep.app (code search)",
                    "title": f"{repo} — {file_path}",
                    "content": snip_text,
                    "url": f"https://grep.app/search?q={quote(addr)}",
                })
            mark_source("grep.app", "ok" if any(f["source"] == "grep.app (code search)" for f in findings) else "empty", grep_url)
        else:
            mark_source("grep.app", "empty")
    except asyncio.TimeoutError:
        mark_source("grep.app", "timeout")
    except Exception:
        mark_source("grep.app", "error")

    # 5. IntelX.io (if API key present)
    if INTELX_KEY:
        try:
            intelx_h = {"x-key": INTELX_KEY}
            intelx_url = (f"https://2.intelx.io/phonebook/search"
                          f"?term={quote(addr)}&target=2&maxresults=20&timeout=10&sort=2&media=0")
            st, data = await http.get(intelx_url, headers=intelx_h, as_json=True, timeout_s=15)
            if st == 200 and isinstance(data, dict):
                for sel in (data.get("selectors") or [])[:15]:
                    val = sel.get("selectvalue") or sel.get("value") or ""
                    stype = sel.get("selectortype") or "?"
                    if val:
                        findings.append({
                            "source": "IntelX.io",
                            "title": f"IntelX selector ({stype}): {val[:60]}",
                            "content": val[:200],
                            "url": f"https://intelx.io/?s={quote(addr)}",
                        })
            mark_source("IntelX.io", "ok" if any(f["source"] == "IntelX.io" for f in findings) else "empty", intelx_url)
        except Exception:
            mark_source("IntelX.io", "error")
    else:
        mark_source("IntelX.io", "empty")

    if findings:
        pi["ok"] = True
        pi["findings"] = findings

    Status.ok(f"Paste/code intelligence: {len(findings)} finding(s)")


# ═════════════════════════════════════════════════════════════════════════════
#  MODUL 25 — Extended Multi-Engine Search
# ═════════════════════════════════════════════════════════════════════════════
async def mod_extended_search(addr, http, R):
    """Bing API, advanced DuckDuckGo operators, PublicWWW source-code search."""
    Status.run("Extended multi-engine search (Bing / DDG operators / PublicWWW)...")
    es = R["extended_search"]
    findings = []

    # 1. Bing Web Search API (if BING_KEY set — 1000 free calls/month)
    if BING_KEY:
        bing_queries = [
            f'"{addr}"',
            f'"{addr}" filetype:csv OR filetype:xls OR filetype:txt',
            f'"{addr}" site:t.me OR site:telegram.me',
        ]
        for query in bing_queries:
            try:
                bing_url = f"https://api.bing.microsoft.com/v7.0/search?q={quote(query)}&count=10"
                bing_h = {"Ocp-Apim-Subscription-Key": BING_KEY}
                st, data = await http.get(bing_url, headers=bing_h, as_json=True, timeout_s=10)
                if st == 200 and isinstance(data, dict):
                    for item in ((data.get("webPages") or {}).get("value") or [])[:5]:
                        findings.append({
                            "source": "Bing Search API",
                            "title": (item.get("name") or item.get("displayUrl") or "")[:100],
                            "content": snippet(item.get("snippet") or "", 200),
                            "url": item.get("url") or "",
                        })
            except Exception:
                pass
        mark_source("Bing Search API", "ok" if any(f["source"] == "Bing Search API" for f in findings) else "empty")
    else:
        mark_source("Bing Search API", "empty")

    # 2. DuckDuckGo — additional operator queries (supplement mod_webmention)
    ddg_extra_queries = [
        (f'"{addr}" filetype:csv OR filetype:xls', "DDG: CSV/XLS files"),
        (f'"{addr}" site:t.me', "DDG: Telegram mentions"),
        (f'"{addr}" "transaction" OR "payment" OR "scam" OR "hack"', "DDG: Fraud context"),
        (f'"{addr}" site:medium.com OR site:substack.com OR site:mirror.xyz', "DDG: Articles"),
    ]
    ddg_h = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/109.0",
        "Accept-Language": "en-US,en;q=0.5",
    }
    for query, label in ddg_extra_queries:
        try:
            ddg_url = f"https://html.duckduckgo.com/html/?q={quote(query)}"
            st, html = await http.get(ddg_url, headers=ddg_h, as_text=True, timeout_s=12)
            if st == 200 and html:
                soup = BeautifulSoup(html, "lxml")
                for result in soup.select(".result")[:5]:
                    link_el = result.select_one(".result__a")
                    snip_el = result.select_one(".result__snippet")
                    if link_el and link_el.get("href"):
                        href = link_el["href"]
                        title_text = link_el.get_text(strip=True)[:100]
                        snip_text = snip_el.get_text(strip=True)[:200] if snip_el else ""
                        if "duckduckgo.com" not in href and addr[:16] in (title_text + snip_text):
                            findings.append({
                                "source": label,
                                "title": title_text,
                                "content": snip_text,
                                "url": href,
                            })
        except Exception:
            pass

    # 3. PublicWWW — search websites by HTML source code content
    try:
        pubwww_url = f"https://publicwww.com/websites/{quote(addr)}/"
        st, html = await http.get(pubwww_url, as_text=True, timeout_s=15)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for el in soup.select(".searchResult a, .result a, table.results a[href]")[:8]:
                href = el.get("href") or ""
                title = el.get_text(strip=True)[:100]
                if href and "publicwww.com" not in href and title:
                    findings.append({
                        "source": "PublicWWW (HTML source search)",
                        "title": title,
                        "content": "Address found embedded in website source code",
                        "url": href,
                    })
        mark_source("PublicWWW", "ok" if any(f["source"] == "PublicWWW (HTML source search)" for f in findings) else "empty", pubwww_url)
    except asyncio.TimeoutError:
        mark_source("PublicWWW", "timeout")
    except Exception:
        mark_source("PublicWWW", "error")

    # 4. Archive.ph — check if address appears in archived pages
    try:
        archiveph_url = f"https://archive.ph/search/?q={quote(addr)}"
        st, html = await http.get(archiveph_url, as_text=True, timeout_s=12)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for el in soup.select(".TEXT-BLOCK, .result, div[id^='row']")[:5]:
                link = el.select_one("a")
                if link and link.get("href") and addr[:16] in el.get_text():
                    findings.append({
                        "source": "Archive.ph",
                        "title": link.get_text(strip=True)[:100],
                        "content": snippet(el.get_text(), 200),
                        "url": link["href"],
                    })
        mark_source("Archive.ph", "ok" if any(f["source"] == "Archive.ph" for f in findings) else "empty", archiveph_url)
    except Exception:
        mark_source("Archive.ph", "error")

    if findings:
        es["ok"] = True
        es["findings"] = findings

    Status.ok(f"Extended search: {len(findings)} additional finding(s)")


# ═════════════════════════════════════════════════════════════════════════════
#  MODUL 26 — Dark Web Deep Intelligence (Tor + Clearnet)
# ═════════════════════════════════════════════════════════════════════════════
def _tor_available() -> bool:
    """Return True if Tor SOCKS5 proxy is running on 127.0.0.1:9050."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(("127.0.0.1", 9050))
        s.close()
        return True
    except Exception:
        return False


async def _tor_get(onion_url: str, addr: str, timeout_s: int = 30) -> list:
    """Fetch an .onion URL via Tor SOCKS5 and extract snippets mentioning addr."""
    findings = []
    try:
        from aiohttp_socks import ProxyConnector  # type: ignore
    except ImportError:
        return findings
    try:
        connector = ProxyConnector.from_url("socks5://127.0.0.1:9050")
        hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/109.0"}
        timeout = aiohttp.ClientTimeout(total=timeout_s)
        async with aiohttp.ClientSession(connector=connector) as tor_sess:
            async with tor_sess.get(onion_url, headers=hdrs, timeout=timeout) as resp:
                if resp.status == 200:
                    html = await resp.text(errors="replace")
                    soup = BeautifulSoup(html, "lxml")
                    title_el = soup.find("title")
                    page_title = title_el.text.strip()[:100] if title_el else onion_url
                    for el in soup.find_all(string=re.compile(re.escape(addr[:20]))):
                        parent = el.find_parent()
                        ctx = snippet(parent.get_text() if parent else str(el), 250)
                        findings.append({
                            "source": "Tor .onion",
                            "onion": onion_url,
                            "title": page_title,
                            "context": ctx,
                        })
                        break  # one hit per page is enough
    except Exception:
        pass
    return findings


async def mod_darkweb_deep(addr, http, R):
    """Deep dark web search via Tor SOCKS5 (if available) + clearnet proxies."""
    Status.run("Deep dark web search (Tor + clearnet proxies)...")
    dw = R["darkweb_deep"]
    findings = []

    # Check Tor
    tor_ok = _tor_available()
    dw["tor_available"] = tor_ok

    if tor_ok:
        Status.ok("Tor SOCKS5 detected on 127.0.0.1:9050 — querying .onion search engines")
        onion_searches = [
            # Ahmia .onion
            (f"http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={quote(addr)}",
             "Ahmia .onion (via Tor)"),
            # Torch .onion
            (f"http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/4a1f6b371c/search.cgi?cmd=Search&pg=0&stype=and&q={quote(addr)}",
             "Torch .onion (via Tor)"),
            # Haystak .onion
            (f"http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion/?q={quote(addr)}",
             "Haystak .onion (via Tor)"),
            # DarkSearch .onion
            (f"http://darkschn4iw2hxvpv2vy2uoxwkvs2padb56t3h4wqztre6upoc5qwgid.onion/search?q={quote(addr)}",
             "DarkSearch .onion (via Tor)"),
        ]
        for onion_url, label in onion_searches:
            tor_findings = await _tor_get(onion_url, addr, timeout_s=35)
            for f in tor_findings:
                f["source"] = label
            findings.extend(tor_findings)
        mark_source("Tor .onion Search", "ok" if findings else "empty")
    else:
        Status.warn("Tor not detected on 127.0.0.1:9050 — install Tor Browser or Tor daemon for .onion access")
        mark_source("Tor .onion Search", "empty")

    # Clearnet dark web proxies (always run, supplement Tor results)
    # OnionSearch Engine
    try:
        onionse_url = f"https://onionsearchengine.com/search.php?search={quote(addr)}&submit=Search&page=1"
        st, html = await http.get(onionse_url, as_text=True, timeout_s=15)
        if st == 200 and html:
            soup = BeautifulSoup(html, "lxml")
            for res in soup.select(".search-result, div.result, .sites")[:5]:
                link = res.select_one("a[href]")
                text_el = res.select_one("p, .snippet, span")
                if link and link.get("href"):
                    title = link.get_text(strip=True)[:100]
                    ctx = text_el.get_text(strip=True)[:200] if text_el else ""
                    if title:
                        findings.append({
                            "source": "OnionSearch Engine (clearnet)",
                            "onion": link["href"],
                            "title": title,
                            "context": ctx,
                        })
        mark_source("OnionSearch Engine", "ok" if any(f["source"].startswith("OnionSearch") for f in findings) else "empty", onionse_url)
    except asyncio.TimeoutError:
        mark_source("OnionSearch Engine", "timeout")
    except Exception:
        mark_source("OnionSearch Engine", "error")

    # DarkSearch.io clearnet
    try:
        darksearch_url = f"https://darksearch.io/api/search?query={quote(addr)}&page=1"
        st, data = await http.get(darksearch_url, as_json=True, timeout_s=15)
        if st == 200 and isinstance(data, dict):
            for item in (data.get("data") or [])[:5]:
                title = item.get("title") or item.get("link") or "?"
                link = item.get("link") or ""
                desc = snippet(item.get("description") or "", 200)
                if link:
                    findings.append({
                        "source": "DarkSearch.io API",
                        "onion": link,
                        "title": title[:100],
                        "context": desc,
                    })
        mark_source("DarkSearch.io API", "ok" if any(f["source"] == "DarkSearch.io API" for f in findings) else "empty", darksearch_url)
    except asyncio.TimeoutError:
        mark_source("DarkSearch.io API", "timeout")
    except Exception:
        mark_source("DarkSearch.io API", "error")

    if findings:
        dw["ok"] = True
        dw["findings"] = findings

    Status.ok(f"Dark web search complete: {len(findings)} finding(s) {'(Tor active)' if tor_ok else '(clearnet only)'}")


# ═════════════════════════════════════════════════════════════════════════════
#  MODUL 27 — Email Deep Intelligence
# ═════════════════════════════════════════════════════════════════════════════
async def mod_email_intel(http, R):
    """Deep email intelligence: EmailRep.io, ProxyNova COMB, Hunter.io verifier."""
    emails = _collect_all_emails(R)
    if not emails:
        mark_source("EmailRep.io", "empty")
        mark_source("ProxyNova COMB", "empty")
        return

    ei = R["email_intel"]
    ei["ok"] = True
    findings = []

    for email in emails[:5]:
        finding: dict = {"email": email, "emailrep": {}, "comb": {}, "hunter": {}}

        # 1. EmailRep.io — email reputation, linked platforms, breach flags
        try:
            er_h = {"User-Agent": USER_AGENT}
            if EMAILREP_KEY:
                er_h["Key"] = EMAILREP_KEY
            er_url = f"https://emailrep.io/{quote(email)}"
            st, data = await http.get(er_url, headers=er_h, as_json=True, timeout_s=10)
            if st == 200 and isinstance(data, dict):
                det = data.get("details") or {}
                finding["emailrep"] = {
                    "reputation": data.get("reputation"),
                    "suspicious": data.get("suspicious", False),
                    "references": data.get("references", 0),
                    "blacklisted": det.get("blacklisted", False),
                    "malicious_activity": det.get("malicious_activity", False),
                    "credentials_leaked": det.get("credentials_leaked", False),
                    "data_breach": det.get("data_breach", False),
                    "profiles": det.get("profiles") or [],
                    "first_seen": det.get("first_seen"),
                    "last_seen": det.get("last_seen"),
                    "spam": det.get("spam", False),
                    "free_provider": det.get("free_provider", False),
                }
        except asyncio.TimeoutError:
            pass
        except Exception:
            pass

        # 2. ProxyNova COMB — credential combo list search (free)
        try:
            comb_url = f"https://api.proxynova.com/comb?query={quote(email)}"
            st, data = await http.get(comb_url, as_json=True, timeout_s=12)
            if st == 200 and isinstance(data, dict):
                lines = (data.get("lines") or [])[:5]
                if lines:
                    finding["comb"] = {
                        "found": True,
                        "count": data.get("count", 0),
                        "samples": [l[:80] for l in lines],
                    }
        except Exception:
            pass

        # 3. Hunter.io email verifier (if HUNTER_KEY set)
        if HUNTER_KEY:
            try:
                hunter_url = (f"https://api.hunter.io/v2/email-verifier"
                               f"?email={quote(email)}&api_key={HUNTER_KEY}")
                st, data = await http.get(hunter_url, as_json=True, timeout_s=10)
                if st == 200 and isinstance(data, dict):
                    d = data.get("data") or {}
                    finding["hunter"] = {
                        "result": d.get("result"),
                        "score": d.get("score"),
                        "disposable": d.get("disposable"),
                        "webmail": d.get("webmail"),
                    }
            except Exception:
                pass

        findings.append(finding)

    ei["findings"] = findings

    emailrep_ok = any(f.get("emailrep") for f in findings)
    comb_ok = any(f.get("comb", {}).get("found") for f in findings)
    mark_source("EmailRep.io", "ok" if emailrep_ok else "empty")
    mark_source("ProxyNova COMB", "ok" if comb_ok else "empty")
    Status.ok(f"Email deep intelligence: {len(findings)} email(s) analyzed")


# ═════════════════════════════════════════════════════════════════════════════
#  HTML REPORT GENERATOR
# ═════════════════════════════════════════════════════════════════════════════
def generate_html_report(addr, addr_type, R, score, category, factors, path_md: str) -> str:
    """Generate interactive HTML companion report with vis.js transaction graph."""
    bc = R["blockchain"]
    tg = R["tx_graph"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    report_id = hashlib.sha1(addr.encode()).hexdigest()[:8].upper()

    # -- vis.js graph data ---------------------------------------------------
    vis_nodes_list = []
    vis_edges_list = []
    color_map = {
        "target":   {"background": "#f0883e", "border": "#d97706"},
        "sender":   {"background": "#388bfd", "border": "#1d4ed8"},
        "receiver": {"background": "#3fb950", "border": "#15803d"},
    }
    for n in (tg.get("nodes") or []):
        ntype = n.get("type") or "sender"
        exchange = n.get("exchange") or ""
        label = (exchange or n.get("label") or (n["addr"][:12] + "…"))[:22]
        if ntype == "target":
            label = "\U0001f3af TARGET\n" + label
        color = color_map.get(ntype, {"background": "#6e7681", "border": "#30363d"})
        recv = n.get("total_received", 0.0)
        sent = n.get("total_sent", 0.0)
        vis_nodes_list.append({
            "id": n["addr"],
            "label": label,
            "color": color,
            "font": {"color": "#e6edf3", "size": 11},
            "title": (f"<b>{n['addr']}</b><br>"
                      f"Type: {ntype}<br>"
                      f"Exchange: {exchange or 'Unknown'}<br>"
                      f"In: {recv:.4f} BTC | Out: {sent:.4f} BTC"),
            "size": 22 if ntype == "target" else 13,
            "borderWidth": 3 if ntype == "target" else 1,
        })

    seen_edges: set = set()
    for e in (tg.get("edges") or []):
        key = (e["from"], e["to"])
        if key not in seen_edges:
            seen_edges.add(key)
            vis_edges_list.append({
                "from": e["from"],
                "to": e["to"],
                "label": f"{e['amount']:.4f}",
                "color": {"color": "#58a6ff", "highlight": "#f0883e", "opacity": 0.7},
                "font": {"color": "#8b949e", "size": 9, "align": "middle"},
                "arrows": "to",
                "width": max(1, min(5, int(e["amount"] * 2 + 1))),
                "title": (f"TX: {e.get('txid', '')[:20]}…<br>"
                          f"Date: {e.get('date', '?')}<br>"
                          f"Amount: {e['amount']:.8f} BTC"),
            })

    vis_nodes_json = json.dumps(vis_nodes_list)
    vis_edges_json = json.dumps(vis_edges_list)
    has_graph = len(vis_nodes_list) > 0

    # -- Risk colors ---------------------------------------------------------
    if score > 75:
        risk_color = "#f85149"
        risk_bg = "rgba(248,81,73,0.15)"
    elif score > 50:
        risk_color = "#f0883e"
        risk_bg = "rgba(240,136,62,0.15)"
    elif score > 20:
        risk_color = "#d29922"
        risk_bg = "rgba(210,153,34,0.15)"
    else:
        risk_color = "#3fb950"
        risk_bg = "rgba(63,185,80,0.15)"

    # -- Build HTML sections -------------------------------------------------
    # Factors list
    factors_html = ""
    if factors:
        rows = "".join(
            f"<li><span class='pill'>{f[0]}</span> <code>{f[1]:+d} pts</code></li>"
            for f in factors
        )
        factors_html = f"<ul class='factor-list'>{rows}</ul>"
    else:
        factors_html = "<p class='muted'>No risk factors detected.</p>"

    # Abuse alerts
    abuse_html = ""
    if R["ofac"]["found"]:
        abuse_html += "<div class='alert alert-crit'>\U0001f534 OFAC Sanctions List — Confirmed hit</div>"
    if R["ransomwhere"]["found"]:
        fams = ", ".join({e.get("family", "?") for e in R["ransomwhere"]["entries"]})
        abuse_html += f"<div class='alert alert-crit'>\U0001f534 Ransomware address — Family: {fams}</div>"
    if R["btcabuse"]["reports"]:
        n_rep = len(R["btcabuse"]["reports"])
        abuse_html += f"<div class='alert alert-high'>\U0001f7e0 BTCAbuse: {n_rep} abuse report(s)</div>"
    if R["cryptoscamdb"]["found"]:
        abuse_html += "<div class='alert alert-high'>\U0001f7e0 CryptoScamDB: Listed as scam/fraud</div>"
    if R["ahmia"]["found"] or R["darkweb_deep"]["findings"]:
        total_dark = len(R["ahmia"]["findings"]) + len(R["darkweb_deep"]["findings"])
        abuse_html += f"<div class='alert alert-med'>⚠️ Dark web mention(s): {total_dark} result(s) found</div>"

    # Exchange attribution table
    exch_rows_html = ""
    for nb_addr, label_v in (tg.get("exchange_tags") or {}).items():
        exch_rows_html += (f"<tr><td><code class='addr'>{nb_addr[:24]}…</code></td>"
                           f"<td><span class='pill pill-blue'>{label_v}</span></td></tr>\n")
    entity_html = ""
    if tg.get("self_entity"):
        entity_html = f"<p>\U0001f3e2 <strong>Target entity:</strong> <span class='pill pill-orange'>{tg['self_entity']}</span></p>"

    # Co-cluster
    co_cluster_html = ""
    for a in (tg.get("co_cluster") or [])[:15]:
        exch = _check_exchange(a)
        tag = f" <span class='pill pill-blue'>{exch}</span>" if exch else ""
        co_cluster_html += f"<li><code class='addr'>{a}</code>{tag}</li>\n"

    # Paste findings table
    paste_rows_html = ""
    for f in (R.get("paste_intel") or {}).get("findings", []):
        paste_rows_html += (
            f"<tr><td><span class='pill pill-gray'>{f['source']}</span></td>"
            f"<td><a href='{f['url']}' target='_blank'>{f.get('title','?')[:60]}</a></td>"
            f"<td class='muted'>{f.get('content','')[:80]}</td></tr>\n"
        )

    # Extended search table
    ext_rows_html = ""
    for f in (R.get("extended_search") or {}).get("findings", []):
        ext_rows_html += (
            f"<tr><td><span class='pill pill-gray'>{f['source']}</span></td>"
            f"<td><a href='{f['url']}' target='_blank'>{f.get('title','?')[:60]}</a></td>"
            f"<td class='muted'>{f.get('content','')[:80]}</td></tr>\n"
        )

    # Dark web findings
    dark_rows_html = ""
    all_dark = list(R["ahmia"]["findings"]) + list((R.get("darkweb_deep") or {}).get("findings", []))
    for f in all_dark[:20]:
        onion = f.get("onion") or "?"
        title = f.get("title") or f.get("context", "?")
        source = f.get("source") or "Dark web"
        dark_rows_html += (
            f"<tr><td><span class='pill pill-red'>{source}</span></td>"
            f"<td class='addr-mono'>{onion[:50]}</td>"
            f"<td>{title[:80]}</td></tr>\n"
        )

    # Email intel table
    email_rows_html = ""
    for f in (R.get("email_intel") or {}).get("findings", []):
        er = f.get("emailrep") or {}
        rep = er.get("reputation") or "unknown"
        suspicious = "<span class='pill pill-red'>⚠️ Suspicious</span>" if er.get("suspicious") else "<span class='pill pill-green'>✅ Clean</span>"
        cred_leaked = "✅ Yes" if er.get("credentials_leaked") else "—"
        profiles = ", ".join((er.get("profiles") or [])[:5]) or "—"
        comb = f.get("comb") or {}
        comb_count = f"Found {comb.get('count',0)} lines" if comb.get("found") else "—"
        email_rows_html += (
            f"<tr>"
            f"<td><code>{f['email']}</code></td>"
            f"<td>{rep} {suspicious}</td>"
            f"<td>{cred_leaked}</td>"
            f"<td class='muted'>{profiles}</td>"
            f"<td>{comb_count}</td>"
            f"</tr>\n"
        )

    # Breach data
    breach_html = ""
    if R["hibp"]["breaches"]:
        breach_html += "<h4>HaveIBeenPwned</h4><ul>"
        for b in R["hibp"]["breaches"]:
            breach_html += f"<li><code>{b.get('email','?')}</code> → {b.get('name','?')}</li>"
        breach_html += "</ul>"
    xon_finds = (R.get("xposedornot") or {}).get("findings", [])
    if xon_finds:
        breach_html += "<h4>XposedOrNot (740+ breaches)</h4>"
        for f in xon_finds:
            names = f.get("breach_names") or []
            if names:
                breach_html += (f"<p><code>{f['email']}</code>: {len(names)} breach(es) — "
                                f"{', '.join(names[:8])}</p>")

    # Research links
    q = quote(addr)
    research_links = [
        ("Blockchain.com", f"https://www.blockchain.com/btc/address/{addr}"),
        ("Mempool.space", f"https://mempool.space/address/{addr}"),
        ("Blockchair", f"https://blockchair.com/bitcoin/address/{addr}"),
        ("OXT.me", f"https://oxt.me/address/{addr}"),
        ("WalletExplorer", f"https://www.walletexplorer.com/address/{addr}"),
        ("BitcoinWhosWho", f"https://bitcoinwhoswho.com/address/{addr}"),
        ("Shodan", f"https://www.shodan.io/search?query={q}"),
        ("Censys", f"https://search.censys.io/search?resource=hosts&q={q}"),
        ("IntelX", f"https://intelx.io/?s={q}"),
        ("URLScan.io", f"https://urlscan.io/search/#page.text:{q}"),
        ("grep.app", f"https://grep.app/search?q={q}"),
        ("Ahmia (Dark Web)", f"https://ahmia.fi/search/?q={q}"),
        ("DarkSearch.io", f"https://darksearch.io/search?query={q}"),
        ("Google (intext)", f"https://www.google.com/search?q=%22{q}%22"),
        ("Bing (intext)", f"https://www.bing.com/search?q=%22{q}%22"),
        ("Yandex", f"https://yandex.com/search/?text={q}"),
        ("DeHashed", f"https://www.dehashed.com/search?query={q}"),
        ("PublicWWW", f"https://publicwww.com/websites/{q}/"),
    ]
    links_html = "".join(
        f'<a href="{url}" target="_blank" class="pill pill-link">{name}</a>'
        for name, url in research_links
    )

    risk_score_pct = min(score, 100)

    html_parts = []
    html_parts.append(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BTC OSINT — {addr[:20]}…</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/vis-network/9.1.2/vis-network.min.js" crossorigin="anonymous"></script>
<style>
:root {{
  --bg:      #0d1117;
  --bg2:     #161b22;
  --bg3:     #21262d;
  --border:  #30363d;
  --text:    #e6edf3;
  --muted:   #8b949e;
  --accent:  #f0883e;
  --green:   #3fb950;
  --red:     #f85149;
  --yellow:  #d29922;
  --blue:    #58a6ff;
  --purple:  #bc8cff;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ background: var(--bg); color: var(--text); font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; font-size: 14px; line-height: 1.6; }}
.container {{ max-width: 1400px; margin: 0 auto; padding: 24px 32px; }}
h1 {{ font-size: 22px; font-weight: 700; color: var(--accent); margin-bottom: 6px; }}
h2 {{ font-size: 16px; font-weight: 600; margin: 28px 0 14px; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}
h3 {{ font-size: 13px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; margin: 16px 0 8px; }}
h4 {{ font-size: 13px; font-weight: 600; margin: 12px 0 6px; }}
.header-meta {{ font-size: 12px; color: var(--muted); margin-bottom: 20px; }}
.address-box {{ font-family: 'Courier New',monospace; font-size: 13px; background: var(--bg3); padding: 10px 14px; border-radius: 6px; border: 1px solid var(--border); word-break: break-all; letter-spacing: 0.5px; margin-bottom: 20px; }}
.section {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 20px 24px; margin-bottom: 18px; }}
.stats-grid {{ display: grid; grid-template-columns: repeat(auto-fill,minmax(160px,1fr)); gap: 12px; margin: 12px 0; }}
.stat-card {{ background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; padding: 14px; }}
.stat-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; margin-bottom: 4px; }}
.stat-value {{ font-size: 18px; font-weight: 700; font-family: monospace; }}
.risk-bar-wrap {{ background: var(--bg3); border-radius: 4px; height: 8px; margin: 10px 0 16px; overflow: hidden; }}
.risk-bar {{ height: 100%; border-radius: 4px; background: {risk_color}; width: {risk_score_pct}%; }}
.risk-badge {{ display: inline-block; padding: 6px 14px; border-radius: 20px; font-weight: 600; font-size: 13px; background: {risk_bg}; border: 1px solid {risk_color}; color: {risk_color}; margin-bottom: 10px; }}
#tx-graph {{ width: 100%; height: 520px; background: #0d1117; border: 1px solid var(--border); border-radius: 6px; margin-bottom: 12px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
thead th {{ background: var(--bg3); padding: 8px 12px; text-align: left; font-weight: 500; color: var(--muted); border-bottom: 1px solid var(--border); font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; }}
tbody td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
tbody tr:hover td {{ background: rgba(255,255,255,0.02); }}
a {{ color: var(--blue); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code {{ font-family: 'Courier New',monospace; font-size: 12px; background: var(--bg3); padding: 2px 5px; border-radius: 3px; color: var(--purple); }}
code.addr {{ color: var(--muted); font-size: 11px; }}
.addr-mono {{ font-family: 'Courier New',monospace; font-size: 11px; color: var(--muted); word-break: break-all; }}
.pill {{ display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 500; }}
.pill-blue {{ background: rgba(88,166,255,0.12); border: 1px solid rgba(88,166,255,0.3); color: var(--blue); }}
.pill-green {{ background: rgba(63,185,80,0.12); border: 1px solid rgba(63,185,80,0.3); color: var(--green); }}
.pill-red {{ background: rgba(248,81,73,0.12); border: 1px solid rgba(248,81,73,0.3); color: var(--red); }}
.pill-orange {{ background: rgba(240,136,62,0.12); border: 1px solid rgba(240,136,62,0.3); color: var(--accent); }}
.pill-gray {{ background: var(--bg3); border: 1px solid var(--border); color: var(--muted); }}
.pill-link {{ background: var(--bg3); border: 1px solid var(--border); color: var(--blue); margin: 3px; padding: 5px 10px; border-radius: 6px; font-size: 12px; display: inline-block; }}
.pill-link:hover {{ background: var(--bg2); border-color: var(--blue); text-decoration: none; }}
.alert {{ padding: 10px 14px; border-radius: 6px; margin: 6px 0; font-size: 13px; }}
.alert-crit {{ background: rgba(248,81,73,0.1); border: 1px solid var(--red); color: var(--red); }}
.alert-high {{ background: rgba(240,136,62,0.1); border: 1px solid var(--accent); color: var(--accent); }}
.alert-med {{ background: rgba(210,153,34,0.1); border: 1px solid var(--yellow); color: var(--yellow); }}
.factor-list {{ list-style: none; padding: 0; }}
.factor-list li {{ padding: 3px 0; font-size: 13px; }}
.muted {{ color: var(--muted); font-size: 12px; }}
ul {{ padding-left: 18px; }}
li {{ padding: 2px 0; }}
.footer {{ margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); text-align: center; }}
</style>
</head>
<body>
<div class="container">

<h1>\U0001f50d Bitcoin OSINT Intelligence Report</h1>
<div class="header-meta">
  Generated: {now} UTC &nbsp;&middot;&nbsp; Report-ID: BTC-{report_id} &nbsp;&middot;&nbsp; Address type: {addr_type}
</div>
<div class="address-box">{addr}</div>

<!-- RISK ASSESSMENT -->
<div class="section">
  <h2 style="margin-top:0">⚠️ Risk Assessment</h2>
  <div class="risk-badge">{category} — {score}/100</div>
  <div class="risk-bar-wrap"><div class="risk-bar"></div></div>
  {abuse_html}
  {factors_html}
</div>

<!-- ON-CHAIN PROFILE -->
<div class="section">
  <h2 style="margin-top:0">\U0001f4ca On-Chain Profile</h2>
  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-label">Total Received</div>
      <div class="stat-value" style="color:var(--green)">{bc['received']} <small style="font-size:12px">BTC</small></div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Total Sent</div>
      <div class="stat-value" style="color:var(--red)">{bc['sent']} <small style="font-size:12px">BTC</small></div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Balance</div>
      <div class="stat-value" style="color:var(--accent)">{bc['balance']} <small style="font-size:12px">BTC</small></div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Transactions</div>
      <div class="stat-value">{bc['n_tx']}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">First TX</div>
      <div class="stat-value" style="font-size:13px">{bc['first_tx'] or '—'}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Last TX</div>
      <div class="stat-value" style="font-size:13px">{bc['last_tx'] or '—'}</div>
    </div>
  </div>
  {entity_html}
</div>
""")

    # Transaction graph section
    if has_graph:
        exch_table_html = ""
        if exch_rows_html:
            exch_table_html = (
                "<h3>\U0001f4b1 Exchange / Entity Attribution</h3>"
                "<table><thead><tr><th>Address</th><th>Exchange / Label</th></tr></thead>"
                f"<tbody>{exch_rows_html}</tbody></table>"
            )
        co_cluster_section_html = ""
        if co_cluster_html:
            co_cluster_section_html = (
                "<h3>\U0001f517 Co-Spending Cluster (same wallet, co-input heuristic)</h3>"
                f"<ul>{co_cluster_html}</ul>"
                "<p class='muted'>These addresses co-signed the same transactions as the target "
                "→ likely same controlling entity.</p>"
            )
        html_parts.append(f"""
<!-- TRANSACTION GRAPH -->
<div class="section">
  <h2 style="margin-top:0">\U0001f578️ Transaction Graph</h2>
  <p class="muted" style="margin-bottom:12px">Interactive 1-hop graph — <span style="color:#f0883e">●</span> TARGET &nbsp; <span style="color:#58a6ff">●</span> Senders &nbsp; <span style="color:#3fb950">●</span> Recipients &nbsp;|&nbsp; Scroll to zoom \xb7 Drag to pan \xb7 Hover for details</p>
  <div id="tx-graph"></div>
  {exch_table_html}
  {co_cluster_section_html}
</div>
""")

    # Paste intel section
    if paste_rows_html:
        html_parts.append(f"""
<!-- PASTE INTELLIGENCE -->
<div class="section">
  <h2 style="margin-top:0">\U0001f4cb Paste &amp; Code Intelligence</h2>
  <table>
    <thead><tr><th>Source</th><th>Link / Title</th><th>Context</th></tr></thead>
    <tbody>{paste_rows_html}</tbody>
  </table>
</div>
""")

    # Extended search section
    if ext_rows_html:
        html_parts.append(f"""
<!-- EXTENDED SEARCH -->
<div class="section">
  <h2 style="margin-top:0">\U0001f50d Extended Multi-Engine Search</h2>
  <table>
    <thead><tr><th>Engine</th><th>Page</th><th>Context</th></tr></thead>
    <tbody>{ext_rows_html}</tbody>
  </table>
</div>
""")

    # Dark web section
    if dark_rows_html:
        tor_alert = (
            "<div class='alert alert-crit'>\U0001f7e2 Tor SOCKS5 active — .onion sources searched directly</div>"
            if R["darkweb_deep"]["tor_available"]
            else "<div class='alert alert-med'>ℹ️ Tor not detected — clearnet proxies only. Install Tor Browser or Tor daemon for .onion access</div>"
        )
        html_parts.append(f"""
<!-- DARK WEB -->
<div class="section">
  <h2 style="margin-top:0">\U0001f311 Dark Web Intelligence</h2>
  {tor_alert}
  <table>
    <thead><tr><th>Source</th><th>Onion / URL</th><th>Context</th></tr></thead>
    <tbody>{dark_rows_html}</tbody>
  </table>
</div>
""")

    # Data breaches section
    if breach_html:
        html_parts.append(f"""
<!-- DATA BREACHES -->
<div class="section">
  <h2 style="margin-top:0">\U0001f513 Data Breaches</h2>
  {breach_html}
</div>
""")

    # Email intel section
    if email_rows_html:
        html_parts.append(f"""
<!-- EMAIL INTELLIGENCE -->
<div class="section">
  <h2 style="margin-top:0">\U0001f4e7 Email Deep Intelligence</h2>
  <table>
    <thead><tr>
      <th>Email</th><th>Reputation</th><th>Creds Leaked</th>
      <th>Platform Profiles</th><th>COMB DB</th>
    </tr></thead>
    <tbody>{email_rows_html}</tbody>
  </table>
</div>
""")

    # Research links
    html_parts.append(f"""
<!-- RESEARCH LINKS -->
<div class="section">
  <h2 style="margin-top:0">\U0001f50e Manual Research Links</h2>
  <p class="muted" style="margin-bottom:10px">Click to open in browser for manual follow-up:</p>
  <div>{links_html}</div>
</div>

<div class="footer">
  BTC OSINT Intelligence Tool &nbsp;|&nbsp; Report-ID: BTC-{report_id}
  &nbsp;|&nbsp; <em>All data from publicly available sources — verify independently.</em>
</div>
</div><!-- /container -->

<script>
(function() {{
  var nodes_data = {vis_nodes_json};
  var edges_data = {vis_edges_json};
  var container = document.getElementById('tx-graph');
  if (!container || nodes_data.length === 0) return;
  var data = {{
    nodes: new vis.DataSet(nodes_data),
    edges: new vis.DataSet(edges_data)
  }};
  var options = {{
    nodes: {{
      shape: 'dot',
      borderWidth: 2,
      font: {{ color: '#e6edf3', size: 12, face: 'monospace' }},
      scaling: {{ min: 10, max: 30 }}
    }},
    edges: {{
      arrows: {{ to: {{ enabled: true, scaleFactor: 0.8 }} }},
      smooth: {{ type: 'curvedCW', roundness: 0.15 }},
      font: {{ size: 10, color: '#8b949e', align: 'middle' }}
    }},
    physics: {{
      enabled: true,
      solver: 'barnesHut',
      stabilization: {{ iterations: 150, updateInterval: 25 }},
      barnesHut: {{ gravitationalConstant: -6000, centralGravity: 0.3, springLength: 140, springConstant: 0.04 }}
    }},
    interaction: {{
      tooltipDelay: 100,
      hideEdgesOnDrag: false,
      hover: true,
      navigationButtons: true,
      keyboard: true
    }},
    layout: {{ improvedLayout: true }}
  }};
  var network = new vis.Network(container, data, options);
}})();
</script>
</body>
</html>""")

    html_content = "\n".join(html_parts)
    html_path = path_md.rsplit(".", 1)[0] + ".html"
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html_content)
    return html_path


# ═════════════════════════════════════════════════════════════════════════════
#  ORCHESTRATION
# ═════════════════════════════════════════════════════════════════════════════
async def run_analysis(addr):
    R = empty_results()
    SOURCE_STATUS.clear()
    connector = aiohttp.TCPConnector(limit=25, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        http = Http(session)

        # Phase 1: Blockchain first (flow addresses needed by entity check)
        await mod_blockchain(addr, http, R)
        mod_entities(addr, R)

        Status.run("Local databases + web search + paste intel (parallel)...")
        # Phase 2: All parallel searches
        await asyncio.gather(
            mod_ofac(addr, http, R),
            mod_ransomwhere(addr, http, R),
            mod_btcabuse(addr, http, R),
            mod_cryptoscamdb(addr, http, R),
            mod_github(addr, http, R),
            mod_reddit(addr, http, R),
            mod_bitcointalk(addr, http, R),
            mod_wayback(addr, http, R),
            mod_pgp(addr, http, R),
            mod_pastebin(addr, http, R),
            mod_walletexplorer(addr, http, R),
            mod_bitcoinwhoswho(addr, http, R),
            mod_ahmia(addr, http, R),
            mod_ddg_pdf(addr, http, R),
            mod_nitter(addr, http, R),
            mod_webmention(addr, http, R),
            mod_tx_graph(addr, http, R),
            mod_paste_intel(addr, http, R),
            mod_extended_search(addr, http, R),
            mod_darkweb_deep(addr, http, R),
            return_exceptions=True,
        )

        # Phase 3: Leak check + domain intel
        # (mod_hibp / mod_xposedornot need PGP+GitHub emails; mod_domain_intel needs Wayback domains)
        Status.run("Leak check + domain intel + email deep intel...")
        await asyncio.gather(
            mod_hibp(http, R),
            mod_xposedornot(http, R),
            mod_domain_intel(http, R),
            return_exceptions=True,
        )

        # Phase 4: IP intel (needs SecurityTrails IPs from phase 3)
        #           Email deep intel (needs all emails collected in phases 1-3)
        await asyncio.gather(
            mod_ip_intel(http, R),
            mod_email_intel(http, R),
            return_exceptions=True,
        )

    return R


def main():
    parser = argparse.ArgumentParser(description="BTC Address OSINT Intelligence Tool")
    parser.add_argument("address", help="Bitcoin address (1.., 3.., bc1..)")
    parser.add_argument("-o", "--output", help="Report file path (optional)")
    args = parser.parse_args()

    addr = args.address.strip()
    valid, addr_type = validate_address(addr)
    Status.header(addr)
    if not valid:
        Status.warn(f"Invalid Bitcoin address: {addr}")
        sys.exit(1)
    Status.ok(f"Address validated — Type: {addr_type}")

    t0 = time.time()
    R = asyncio.run(run_analysis(addr))
    duration = time.time() - t0

    score, category, factors = calculate_risk_score(R)
    identities, multi, similar = correlate_identities(R)
    timeline = build_timeline(R)
    report = render_report(addr, addr_type, R, score, category, factors,
                           identities, multi, similar, timeline, duration)

    if args.output:
        path = args.output
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(SCRIPT_DIR, f"report_{addr[:12]}_{ts}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(report)

    # Print report directly to terminal
    print(f"\n{'═' * 80}")
    print(report)
    print(f"{'═' * 80}")

    Status.done(path, duration, score, category)

    # Automatically open the file in the system viewer (macOS / Linux)
    try:
        import platform as _plat
        if _plat.system() == "Darwin":
            subprocess.run(["open", path], check=False)
        elif _plat.system() == "Linux":
            subprocess.run(["xdg-open", path], check=False)
    except Exception:
        pass


if __name__ == "__main__":
    main()
