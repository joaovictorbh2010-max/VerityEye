<h1 align="center">verityeye</h1>

<p align="center">
  <b>An everyday security hygiene kit written in pure Python.</b><br>
  Scan a project for leaked secrets, check a file's reputation by its hash, and spot scam / phishing links before you click.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.8%2B-blue?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none%20required-brightgreen">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-yellow">
</p>

---

> [!NOTE]
> verityeye is an **educational** tool. The secret scanner reads your own code,
> the hash checker never uploads your file (only its hash), and the scam analyzer
> works fully offline with rules.

---

## Features

| Module | What it does |
|---|---|
| **secrets** | Scans a folder and flags leaked passwords, API keys and tokens left in the code. The secret value is **masked** in the output |
| **hashcheck** | Computes a file's SHA-256 and checks its reputation on VirusTotal (free API key). The file itself is **never uploaded** |
| **phish** | Analyzes a link or an email text and rates the **scam risk** (low / medium / high) with the reasons |
| **Zero dependencies** | Runs on the Python standard library alone; `requests` is only needed for the VirusTotal lookup |

## 📦 Installation

**Requirement:** [Python 3.8 or newer](https://www.python.org/downloads/).

```bash
git clone https://github.com/joaovictorbh2010-max/verityeye.git
cd verityeye

# Optional, only for the hashcheck module:
pip install requests
# then set a free VirusTotal key:
#   Windows:  set VT_API_KEY=your_key
#   Linux/mac: export VT_API_KEY=your_key
```

## How to use

### Interactive menu

```bash
python verityeye.py
```

```
  ===== MENU =====
  1) Scan a folder for leaked secrets
  2) Check a file's reputation (hash)
  3) Analyze a link / email for scam signs
  0) Exit
```

### Command line

```bash
# Look for leaked secrets in a project
python verityeye.py secrets ./my-project

# Check if a file is known malware (needs VT_API_KEY)
python verityeye.py hashcheck ./suspicious.exe

# Analyze a suspicious link or pasted email
python verityeye.py phish "http://paypal-secure.login.ru/verify your account"
```

## 📊 Example output

```
[*] Scanning ./my-project for leaked secrets...
[!]   src/config.py:2  AWS Access Key  -> AKIA****PLE
[!]   src/config.py:3  Generic password/secret  -> supe****123
[x] 2 possible secret(s) found. Remove them and rotate the keys.

  Link: http://paypal-secure.login.ru/verify
[!]     - Not using HTTPS
[!]     - Mentions 'paypal' but the real domain is 'login.ru'
[!]   Pressure/scam words: account, password, suspended, urgent, verify
  Scam risk: HIGH (10/10) — 8 warning sign(s).
```

## ⚙️ How it works

1. **secrets:** walks the folder (skipping `.git`, `node_modules`, `venv`, binaries), matches known key/token patterns line by line, and masks the value so the report itself leaks nothing.
2. **hashcheck:** hashes the file locally with SHA-256 and queries the VirusTotal API by hash only. Without a key, it prints the hash and a link to check it by hand.
3. **phish:** extracts links and inspects them (raw IP, punycode, look-alike brand domain, shorteners, `@` tricks, no HTTPS), scans the text for pressure words, and compares link text with the real destination.

## 🗂️ Project structure

```
verityeye/
├── verityeye.py       # the whole tool, in one file
├── requirements.txt   # optional dependency (requests)
├── README.md          # this file
├── LICENSE            # MIT license
└── .gitignore         # ignores caches and secrets
```

## 📄 License

Distributed under the **MIT** license. See [LICENSE](LICENSE).

---

<p align="center"><i>Small checks, big peace of mind. Stay safe out there. 🔒</i></p>
