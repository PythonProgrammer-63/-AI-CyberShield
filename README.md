# AI CyberShield

An offline-first cybersecurity, app auditing, phishing defense, and device self-defense suite built with **Kotlin & Jetpack Compose** for Android (`app/`), alongside a companion **Python** cross-platform desktop suite (`AI_CYBERSHIELD/`).

AI CyberShield uses official, privacy-respecting Android APIs—without root access, broad storage permissions, `QUERY_ALL_PACKAGES`, or intrusive Accessibility screen-scraping—to help users inspect apps, APKs, logs, links, and alerts on their own devices.

---

## Key Features (Android App)

### 🛡️ Live Device & App Security Auditor
- Audits real OS posture signals: screen lock/biometrics, USB debugging (ADB), Developer Options, root/`test-keys` integrity, unknown-app install permission, active network/VPN transport, and enabled Accessibility services.
- Inspects visible launcher, browser, mail, share-target, and common social/mail apps (`WhatsApp`, `WhatsApp Business`, `Instagram`, `Telegram`, `Gmail`, `Outlook`) using Play-compliant `<queries>`.
- Flags apps strictly as **`CRITICAL`** (malicious or background data-stealing indicators such as Accessibility screen-hijack combos, SMS/OTP or call-log exfiltration combos, stealth background mic/camera + location tracking, dropper overlays, active third-party Accessibility control, or untrusted sideloaded/debuggable sensitive access) or **`NORMAL`** otherwise.
- Consented foreground app activity monitoring via Android's official **Usage Access** (`PACKAGE_USAGE_STATS`).

### ⚡ Auto Guard & Instant Threat Alerts
- Real-time **`NotificationListenerService`** (`CyberNotificationGuardService`) inspects incoming notification alerts from Gmail, Outlook, WhatsApp, Instagram, Telegram, SMS, browsers, and spam/fraud call alerts when the user enables Notification Access.
- Fires immediate high-priority Android system notifications (`POST_NOTIFICATIONS` requested at runtime on Android 13+) when suspicious or critical threats arrive.
- Scheduled **30-minute periodic background scan** powered by Android `JobScheduler` (`PeriodicSecurityJobService`) checking installed apps and app self-defense integrity.

### 🔒 App Self-Defense & Attacker IP Blocklist
- Hardened manifest & network configuration: `android:allowBackup="false"` and cleartext HTTP disabled via `res/xml/network_security_config.xml`.
- Live self-defense flaw checks: backup extraction lock, HTTPS-only policy, debuggable build flag, root/`test-keys`, and anti-hooking loopback port probe (Frida ports `27042`/`27043`).
- Local **Attacker IP Blocklist** stored in Room that automatically captures and quarantines IP indicators from repeated login lockouts, tampered vault decryptions, prompt-injection attempts, active hooking probes, and critical alerts (plus manual block/unblock controls).
- Enforces quarantine inside AI CyberShield's authorized scanner.

### 📦 Pre-Install APK & Malicious Log Scanner
- Inspect downloaded `.apk` files **before installation** via Storage Access Framework (`OpenDocument`) or Android's `ACTION_VIEW` / `ACTION_SEND` intents.
- Computes **SHA-256** hash, inspects signing certificate presence, `targetSdkVersion`, `FLAG_DEBUGGABLE`, dangerous permission combinations, and ZIP structure (DEX/native `.so` counts, shell scripts, and embedded `.apk`/`.jar`/`.dex` payloads) without extracting untrusted files to disk.
- Queries Android's official `ActivityManager.getHistoricalProcessExitReasons` (API 30+) and scans imported `.txt`/logcat/firewall files for malicious indicators (`DexClassLoader`, Accessibility abuse, root/Frida traces, C2/shell patterns).

### 🎯 Attacker Perspective (Defensive Kill-Chain)
- Live tactical exposure view (`Initial Access`, `Credential Access`, `Persistence & Spyware`, `Execution`, `Privilege Escalation`, `Collection & Exfiltration`, `Network Exposure`, `Incident Signals`) computed directly from real device settings, app audits, APK scans, open ports, and threat logs—with one-tap jump links to remediate each finding.

### 📧 Email, WhatsApp, Instagram & Link Guard
- Channel-aware phishing & scam analyzer supporting **Auto**, **Email**, **WhatsApp**, **Instagram**, **SMS**, and **URLs**.
- Checks email `From`/`Reply-To` mismatches, SPF/DKIM/DMARC failure cues, risky attachments (`.apk`, `.exe`, `.zip`, `.html`), job/task/crypto/KYC/UPI/verified-badge scams, shorteners, punycode (`xn--`), raw IP URLs, and high-entropy domains.
- Works via paste, **Share → AI CyberShield**, **1-tap Clipboard scan**, and **`.eml` / `.txt` file import**.

### 🧰 Additional Security Modules
- **Authorized Network Scanner:** Lists local interfaces, checks loopback/private RFC1918 TCP ports (with explicit authorization confirmation), and imports Nmap XML/stdout (XXE-safe parser).
- **Passive Vulnerability Scanner:** Checks pasted code snippets, configs, and service banners for weak crypto, hardcoded secrets, `eval`/`exec`, `shell=True`, and legacy CVE banners.
- **Attack Investigator:** Extracts IPs, domains, and CVEs from logs and correlates against user watchlists.
- **Encrypted Local Vault & Auth:** `PBKDF2-HMAC-SHA256` (100,000 iterations) account hashing with brute-force lockout and `AES-256-GCM` note encryption.
- **Offline Private AI Assistant:** Rule-based defensive cybersecurity assistant with a prompt-injection shield.
- **Exportable Security Reports:** Shareable summary report via Android Share Sheet.

---

## Companion Python Suite (`AI_CYBERSHIELD/`)

The repository also includes a standalone Python implementation under `AI_CYBERSHIELD/` covering core security engines, FastAPI backend helpers, tests (`unittest`), and a desktop PyInstaller packaging script (`AI_CYBERSHIELD/packaging/build_desktop.py`).

Run the Python checks locally:

```bash
PYTHONPATH=AI_CYBERSHIELD python3 AI_CYBERSHIELD/main.py --check
python3 -m unittest discover -s AI_CYBERSHIELD/tests -t AI_CYBERSHIELD -v
```

> **Windows executable note:** Build the desktop `.exe` on a Windows machine with Python and PyInstaller using `AI_CYBERSHIELD/packaging/build_desktop.py`.

---

## Tech Stack (Android)

- **Language:** Kotlin (`2.4.21`)
- **UI:** Jetpack Compose + Material 3 (Dark & OLED Pure Black themes, bundled Space Grotesk / Inter / JetBrains Mono fonts)
- **Persistence:** Room Database (`v3`, SQLite)
- **Concurrency:** Kotlin Coroutines & Flow + `ViewModel` / `StateFlow`
- **Background & OS APIs:** `NotificationListenerService`, `JobScheduler`, `UsageStatsManager`, `AccessibilityManager` (read-only audit), `ActivityManager.getHistoricalProcessExitReasons`, Storage Access Framework (`OpenDocument`)
- **Build:** Gradle (Kotlin DSL), AGP `9.1.1`, `minSdk 24`, `targetSdk 37`

---

## Android Sandbox & Privacy Boundaries

AI CyberShield is strictly defensive and honors Android's security model:
- Does **not** request `QUERY_ALL_PACKAGES`, `READ_EXTERNAL_STORAGE`, `READ_MEDIA_IMAGES`, `READ_CALL_LOG`, `READ_SMS`, or an `AccessibilityService` screen reader.
- Normal Android apps **cannot** silently read live Chrome tab contents, encrypted in-app Gmail/WhatsApp/Instagram databases without notifications, other apps' private `logcat` streams, live phone call audio, or block ISP traffic system-wide without a VPN/root firewall.
- Automatic background monitoring operates strictly through user-consented **Notification Access**, **Usage Access**, **Alert Notifications**, **Share Sheet**, **Clipboard**, and **Storage Access Framework** file imports.
- IP addresses are treated strictly as network indicators, not proof of personal identity.

---

## Project Structure

```text
├── app/                          # Native Android app (Kotlin + Jetpack Compose)
│   └── src/main/
│       ├── AndroidManifest.xml   # Permissions, <queries>, APK/Share intents, Guard services
│       ├── res/xml/              # network_security_config.xml (HTTPS-only)
│       └── java/com/example/
│           ├── data/             # Room entities & CyberShieldDatabase (v3)
│           ├── security/         # DeviceAuditor, ApkScanner, AppThreatAnalyzer,
│           │                     # SelfDefenseEngine, CyberNotificationGuardService,
│           │                     # PeriodicSecurityJobService, ThreatAlertNotifier,
│           │                     # CryptoEngine, SecurityEngines
│           ├── viewmodel/        # CyberShieldViewModel & DashboardUiState
│           └── ui/               # M3 theme, components, primary & advanced Compose screens
├── AI_CYBERSHIELD/               # Companion Python desktop/CLI security suite & tests
├── gradle/                       # Version catalog & wrapper
├── build.gradle.kts
├── settings.gradle.kts
└── metadata.json
```

---

## Build & Run (Android)

1. Open the project in **Android Studio** (supporting AGP `9.1.1` / Kotlin `2.4.21`).
2. Let Gradle sync dependencies.
3. Build and run the `app` configuration on an Android device or emulator (`API 24+`).
4. *(Optional)* Inside the app, open **Auto Guard & Self-Defense** to grant **Notification Access**, **Allow Alerts**, and **Usage Access** (on the Home screen) for live background monitoring.

---

## Disclaimer

This application is intended solely for **defensive security, privacy auditing, and authorized testing** on devices and networks you own or have explicit permission to assess.
