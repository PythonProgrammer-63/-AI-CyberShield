# AI CyberShield v1.0 — Complete 100% Python Cybersecurity Suite

**100% Python** cybersecurity and digital privacy platform designed for Android (Buildozer), Windows, and Linux (PyInstaller). No Java, Kotlin, JavaScript, HTML, or CSS application source code is used inside `AI_CYBERSHIELD/`.

---

## Implemented Modules (All 8 Active)

1. **Core Auth, Dashboard & Settings** — Thread-safe SQLite v2 (`WAL`, FKs, migrations), Argon2id password hashing (automatic stdlib `scrypt` fallback), brute-force lockout, hashed session tokens, password rotation, sanitized audit logging, Dark/OLED theme, and cross-module live dashboard.
2. **Network Security (`security_modules/network_monitor.py`, `nmap_analyzer.py`)** — Local interface/environment discovery, Linux `/proc/net/arp` reader, explicit-authorization loopback/RFC1918 TCP port checker, XXE-hardened Nmap XML & text parser, optional safe `nmap` CLI runner (`shell=False`), suspicious port flags, and SQLite inventory.
3. **AI Threat Intelligence (`ai_engine/threat_detection.py`, `anomaly_detection.py`, `risk_scoring.py`)** — Hybrid log rule signatures, per-IP frequency burst detection, robust MAD z-score & Shannon entropy anomaly detector (optional `scikit-learn` `IsolationForest`), explainable 0–100 risk scores, recommendations, and history.
4. **AI Vulnerability Assessment (`security_modules/vulnerability_scanner.py`)** — Passive service/version CVE correlation from Nmap output, configuration auditing, and Python static security code review (`eval`, `exec`, `pickle`, `shell=True`, `yaml.load`, weak hashes, hardcoded secrets, SQLi f-strings, `verify=False`). Never exploits targets.
5. **AI Phishing & Scam Detector (`ai_engine/phishing_detection.py`)** — Structural URL analysis (HTTP login paths, `@` trick, raw IP host, punycode `xn--`, shorteners, suspicious TLDs, entropy, excessive subdomains, redirect params, brand lookalikes) + social-engineering & Naive Bayes scam-text classifier with cautious evidence-backed verdicts.
6. **Privacy Protection Center & Encrypted Vault (`privacy/`, `security_modules/privacy_auditor.py`)** — Personal data inventory, Android permission risk scorer, and per-user encrypted vault (`cryptography.Fernet` primary, built-in stdlib `PBKDF2-HMAC-CTR` Encrypt-then-MAC fallback).
7. **Cyber Attack Investigator (`security_modules/attack_investigator.py`)** — Firewall/server/auth log parser, IOC extractor (IPv4, domains, URLs, SHA256/MD5, CVEs), IP scope classifier, watchlist matching, incident timeline, strict separation of **Observed Facts**, **Intelligence Matches**, and **Hypotheses**, and explicit disclaimer that IP addresses do not prove personal identity.
8. **Private AI Assistant, Automation & Reporting (`ai_engine/ai_assistant.py`, `automation/`, `reports/`, `backend/api/`)** — Offline-first assistant with prompt-injection shield & optional `llama-cpp-python` adapter, non-destructive scheduled checks, approval-gated alerts, PDF/JSON/TXT report exporter (ReportLab + zero-dependency PDF 1.4 writer), and optional authenticated/rate-limited FastAPI backend.

---

## Installation & Execution

```bash
cd AI_CYBERSHIELD
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Headless check across all 8 modules & SQLite v2
python3 main.py --check

# Launch the responsive Kivy GUI (Windows / Linux)
python3 main.py

# Optional FastAPI backend (requires: pip install fastapi uvicorn)
python3 main.py --serve-api --host 127.0.0.1 --port 8000
```

### Tests

```bash
pytest tests -v
# or zero-dependency runner:
python3 -m unittest discover -s tests -v
```

### Packaging

- **Desktop (Windows/Linux):** `python3 packaging/build_desktop.py` (requires `pyinstaller`)
- **Android APK (Linux):** `buildozer -v android debug`

---

## Environment Limitation Note

This AI Studio workspace's Streaming Android Emulator builds and previews native Kotlin/Jetpack Compose APKs only and does not include Kivy, Buildozer, `argon2-cffi`, `cryptography`, `reportlab`, or `pytest`. Every pure-Python module, fallback engine (scrypt, PBKDF2-HMAC-CTR vault, statistical anomaly detector, Naive Bayes phishing classifier, PDF 1.4 writer), syntax compilation, and test suite in `AI_CYBERSHIELD/` was executed and verified using Python 3.11 stdlib.

## Platform Notes

- **Android Sandbox:** Raw packet capture, ARP sweeps without root, and cross-app permission inspection are restricted by Android; use Nmap XML imports, authorized lab checks, and exported permission lists.
- **Heavy AI Packages:** `llama-cpp-python` and `scikit-learn` target desktop first; mobile builds run cleanly on the built-in offline engines.
