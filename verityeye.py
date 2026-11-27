#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verityeye - an everyday security hygiene kit (ethical, standard library only).

Modules:
    secrets  -> scan a folder for leaked passwords / API keys in the code
    hashcheck-> check a file's reputation by its SHA-256 hash (VirusTotal)
    phish    -> analyze a link or an email text for scam / phishing signs

Usage:
    python verityeye.py                      -> interactive menu
    python verityeye.py secrets ./my-project
    python verityeye.py hashcheck ./file.exe
    python verityeye.py phish "http://paypal-secure.login.ru/verify"

Optional:
    pip install requests        # only needed for the VirusTotal lookup
    set VT_API_KEY=...          # free key from virustotal.com (hashcheck module)
The tool works without any key or internet, except the VirusTotal lookup.
"""

import argparse
import hashlib
import ipaddress
import os
import re
import sys
from urllib.parse import urlparse

__version__ = "1.0.0"

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(errors="replace")
        except (ValueError, OSError):
            pass


# =============================================================================
# CORES
# =============================================================================
class Color:
    GREEN = "\033[92m"; RED = "\033[91m"; YELLOW = "\033[93m"
    CYAN = "\033[96m"; BLUE = "\033[94m"; GRAY = "\033[90m"
    BOLD = "\033[1m"; RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for n in ("GREEN", "RED", "YELLOW", "CYAN", "BLUE", "GRAY", "BOLD", "RESET"):
            setattr(cls, n, "")


if os.name == "nt":
    os.system("")
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    Color.disable()


def ok(m):    print(f"{Color.GREEN}[+]{Color.RESET} {m}")
def info(m):  print(f"{Color.CYAN}[*]{Color.RESET} {m}")
def warn(m):  print(f"{Color.YELLOW}[!]{Color.RESET} {m}")
def err(m):   print(f"{Color.RED}[x]{Color.RESET} {m}")


# =============================================================================
# MÓDULO 1 - SCANNER DE SEGREDOS
# =============================================================================
# Cada regra: (nome, regex). O valor casado é mascarado antes de mostrar.
SECRET_RULES = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Key", re.compile(r"(?i)aws_secret[^\n]{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9A-Za-z]{24,}")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("Generic password/secret", re.compile(
        r"(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*['\"]([^'\"\s]{6,})['\"]")),
]

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__",
             "dist", "build", ".idea", ".vscode"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".exe",
            ".dll", ".so", ".jar", ".class", ".ico", ".mp3", ".mp4", ".woff",
            ".ttf", ".lock", ".min.js", ".map"}
MAX_FILE = 2 * 1024 * 1024  # 2 MB: ignora arquivos muito grandes


def mask(value):
    """Esconde o segredo, deixando só uma dica (ex.: AKIA****3X8Q)."""
    value = value.strip()
    if len(value) <= 8:
        return value[0] + "****"
    return value[:4] + "****" + value[-3:]


def scan_file(path):
    hits = []
    try:
        if os.path.getsize(path) > MAX_FILE:
            return hits
        with open(path, "r", encoding="utf-8", errors="strict") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return hits  # binário ou ilegível: ignora
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 500:
            continue
        for name, rx in SECRET_RULES:
            m = rx.search(line)
            if m:
                raw = m.group(1) if m.groups() else m.group(0)
                hits.append({"file": path, "line": i, "type": name, "masked": mask(raw)})
    return hits


def module_secrets(folder):
    if not os.path.isdir(folder):
        err(f"'{folder}' is not a folder.")
        return None
    print()
    info(f"Scanning {os.path.abspath(folder)} for leaked secrets...")
    findings, files = [], 0
    for root, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if any(name.lower().endswith(e) for e in SKIP_EXT):
                continue
            files += 1
            findings.extend(scan_file(os.path.join(root, name)))
    for h in findings:
        rel = os.path.relpath(h["file"], folder)
        warn(f"  {rel}:{h['line']}  {Color.BOLD}{h['type']}{Color.RESET}  -> {h['masked']}")
    print()
    if findings:
        err(f"{len(findings)} possible secret(s) found in {files} file(s). "
            f"Remove them and rotate the keys.")
    else:
        ok(f"No secrets found in {files} file(s).")
    return {"module": "secrets", "folder": folder, "files": files, "findings": findings}


# =============================================================================
# MÓDULO 2 - VERIFICADOR DE ARQUIVO (HASH + VIRUSTOTAL)
# =============================================================================
def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def module_hashcheck(path):
    if not os.path.isfile(path):
        err(f"'{path}' is not a file.")
        return None
    print()
    info(f"Hashing {path} (the file itself is NEVER uploaded)...")
    digest = sha256_of(path)
    ok(f"SHA-256: {digest}")

    key = os.environ.get("VT_API_KEY")
    if not key:
        warn("No VT_API_KEY set. To check the reputation, either:")
        print("    1) Get a free key at virustotal.com and set VT_API_KEY, or")
        print(f"    2) Paste this hash at https://www.virustotal.com/gui/search/{digest}")
        return {"module": "hashcheck", "file": path, "sha256": digest, "verdict": "not checked"}

    try:
        import urllib.request
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/files/{digest}",
            headers={"x-apikey": key})
        import json
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.load(r)
        stats = data["data"]["attributes"]["last_analysis_stats"]
        mal, susp = stats.get("malicious", 0), stats.get("suspicious", 0)
        if mal or susp:
            err(f"VirusTotal: {mal} engine(s) flag it as MALICIOUS, {susp} suspicious.")
            verdict = "malicious"
        else:
            ok("VirusTotal: no engine flagged this file as malicious.")
            verdict = "clean"
    except Exception as e:  # noqa: BLE001 - erros de rede/HTTP viram mensagem amigável
        msg = str(e)
        if "404" in msg:
            info("VirusTotal has never seen this file (unknown, not necessarily safe).")
            verdict = "unknown"
        else:
            err(f"Could not reach VirusTotal: {msg}")
            verdict = "error"
    return {"module": "hashcheck", "file": path, "sha256": digest, "verdict": verdict}


# =============================================================================
# MÓDULO 3 - ANALISADOR DE GOLPE / PHISHING
# =============================================================================
BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "netflix",
          "facebook", "instagram", "whatsapp", "nubank", "itau", "bradesco",
          "santander", "banco", "mercadolivre", "steam", "binance", "correios"]

SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"}

URGENCY = ["urgent", "verify", "verify your", "suspended", "locked",
           "immediately", "confirm your", "update your", "password",
           "click here", "act now", "limited time", "account", "winner",
           "congratulations", "prize", "refund", "unusual activity",
           "verifique", "urgente", "suspenso", "bloqueado", "senha",
           "clique aqui", "premio", "ganhou", "atualize"]

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
ANCHOR_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S)


def registrable(host):
    """Pega o 'domínio registrável' de forma simples (as 2 últimas partes)."""
    parts = host.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def analyze_url(url):
    flags = []
    try:
        p = urlparse(url)
    except ValueError:
        return ["Malformed URL"], 3
    host = p.hostname or ""
    if "@" in (p.netloc or ""):
        flags.append("URL contains '@' (can hide the real destination)")
    try:
        ipaddress.ip_address(host)
        flags.append("Uses a raw IP address instead of a domain name")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("Uses punycode (look-alike characters)")
    if host.count(".") >= 4:
        flags.append("Unusually many subdomains")
    if registrable(host) in SHORTENERS:
        flags.append("Link shortener hides the real destination")
    if p.scheme == "http":
        flags.append("Not using HTTPS")
    reg = registrable(host)
    for brand in BRANDS:
        if brand in host and brand not in reg:
            flags.append(f"Mentions '{brand}' but the real domain is '{reg}'")
            break
        if brand in reg and reg != f"{brand}.com" and "-" in reg:
            flags.append(f"Look-alike brand domain: '{reg}'")
            break
    score = min(10, len(flags) * 2 + (2 if any("brand" in f.lower() or "domain" in f.lower()
                                               for f in flags) else 0))
    return flags, score


def module_phish(text):
    print()
    info("Analyzing the message/link for scam signs...")
    text = text.strip()
    all_flags = []

    urls = URL_RE.findall(text)
    if not urls and ("." in text and " " not in text):
        urls = [text if text.startswith("http") else "http://" + text]

    max_url_score = 0
    for url in urls:
        flags, score = analyze_url(url.rstrip(".,);"))
        max_url_score = max(max_url_score, score)
        print(f"\n  {Color.BOLD}Link:{Color.RESET} {url}")
        for f in flags:
            warn(f"    - {f}")
        if not flags:
            ok("    - no obvious red flags in this link")
        all_flags.extend(flags)

    # Texto de e-mail: links cujo texto não bate com o destino real.
    for href, label in ANCHOR_RE.findall(text):
        label_clean = re.sub(r"<[^>]+>", "", label).strip()
        if label_clean.startswith("http"):
            if registrable(urlparse(href).hostname or "") != registrable(urlparse(label_clean).hostname or ""):
                all_flags.append(f"Link text says '{label_clean}' but points to '{href}'")
                warn(f"  - Link text and real destination do not match")

    found_words = sorted({w for w in URGENCY if re.search(r"\b" + re.escape(w) + r"\b", text, re.I)})
    if found_words:
        warn(f"  Pressure/scam words: {', '.join(found_words[:8])}")
        all_flags.extend(found_words)

    text_score = min(6, len(found_words))
    total = min(10, max_url_score + text_score)
    level = "LOW" if total <= 2 else "MEDIUM" if total <= 5 else "HIGH"
    color = {"LOW": Color.GREEN, "MEDIUM": Color.YELLOW, "HIGH": Color.RED}[level]
    print()
    print(f"  {color}{Color.BOLD}Scam risk: {level}{Color.RESET} ({total}/10) — "
          f"{len(all_flags)} warning sign(s).")
    if level != "LOW":
        info("Do not click or share data. When in doubt, go to the site by typing "
             "the address yourself.")
    return {"module": "phish", "input": text[:200], "risk": level,
            "score": total, "flags": all_flags}


# =============================================================================
# MENU + LINHA DE COMANDO
# =============================================================================
LOGO = r"""
                   _ _
 __   _____ _ __(_) |_ _   _  ___ _   _  ___
 \ \ / / _ \ '__| | __| | | |/ _ \ | | |/ _ \
  \ V /  __/ |  | | |_| |_| |  __/ |_| |  __/
   \_/ \___|_|  |_|\__|\__, |\___|\__, |\___|
                       |___/      |___/
"""


def _prompt(t):
    try:
        return input(t)
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(0)


def menu():
    print(f"{Color.CYAN}{LOGO}{Color.RESET}")
    print(f"  {Color.BOLD}verityeye v{__version__}{Color.RESET} - everyday security hygiene kit")
    while True:
        print(f"\n{Color.BOLD}  ===== MENU ====={Color.RESET}")
        print("  1) Scan a folder for leaked secrets")
        print("  2) Check a file's reputation (hash)")
        print("  3) Analyze a link / email for scam signs")
        print("  0) Exit")
        choice = _prompt("\n  Choose: ").strip()
        if choice == "1":
            f = _prompt("  Folder path: ").strip().strip('"')
            if f:
                module_secrets(f)
        elif choice == "2":
            f = _prompt("  File path: ").strip().strip('"')
            if f:
                module_hashcheck(f)
        elif choice == "3":
            t = _prompt("  Paste the link or email text: ").strip()
            if t:
                module_phish(t)
        elif choice == "0":
            info("Bye!")
            return
        else:
            warn("Invalid option.")


def build_parser():
    p = argparse.ArgumentParser(
        prog="verityeye",
        description="verityeye - an everyday security hygiene kit. "
                    "No arguments opens the interactive menu.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python verityeye.py secrets ./my-project\n"
               "  python verityeye.py hashcheck ./file.exe\n"
               '  python verityeye.py phish "http://paypal-secure.ru/verify"\n')
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("secrets", help="scan a folder for leaked secrets")
    s.add_argument("folder")
    h = sub.add_parser("hashcheck", help="check a file's reputation by its hash")
    h.add_argument("file")
    ph = sub.add_parser("phish", help="analyze a link / email for scam signs")
    ph.add_argument("text")
    p.add_argument("-v", "--version", action="version", version=f"verityeye {__version__}")
    return p


def main():
    args = build_parser().parse_args()
    if not args.command:
        menu()
        return 0
    if args.command == "secrets":
        data = module_secrets(args.folder)
    elif args.command == "hashcheck":
        data = module_hashcheck(args.file)
    elif args.command == "phish":
        data = module_phish(args.text)
    else:
        return 1
    return 0 if data is not None else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        warn("Interrupted.")
        sys.exit(130)
