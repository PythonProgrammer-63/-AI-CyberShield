[app]

title = AI CyberShield
package.name = aicybershield
package.domain = org.aicybershield

source.dir = .
source.include_exts = py,txt
source.exclude_dirs = tests,database,__pycache__,.git,.buildozer,bin,packaging

version = 1.0.0

# Android requirements (build on Linux via Buildozer)
# Note: argon2-cffi, cryptography, scikit-learn, and llama-cpp-python require
# C/C++ cross-compilation recipes on Android. AI CyberShield includes built-in
# pure-Python stdlib fallbacks for password hashing (scrypt), authenticated vault
# encryption (PBKDF2-HMAC-CTR), anomaly/phishing detection, and PDF 1.4 export.
requirements = python3,kivy==2.3.0,sqlite3

orientation = portrait
fullscreen = 0

android.api = 34
android.minapi = 24
android.archs = arm64-v8a, armeabi-v7a
android.allow_backup = False
android.permissions = INTERNET

[buildozer]
log_level = 2
warn_on_root = 1
