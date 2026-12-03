# cryptrox
🔐 Zero-dependency Go CLI for smart hash detection, wordlist cracking, Base64 utilities, and PBKDF2-backed authenticated encryption.
# 🔐 CryptRox

![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen?style=flat)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat)

**Hashes, Base64 & Authenticated Encryption — straight from your terminal.**

CryptRox is a lightweight, zero-dependency command-line cryptographic and hash analysis toolkit written in pure Go. Feed it a string or file path via CLI arguments or launch the guided interactive mode to auto-detect formats, run wordlist attacks, encode/decode Base64, or encrypt payloads with a password.

---

## ✨ Key Features

- **Smart Pattern Detection (`internal/detect`)** — Automatically identifies MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, bcrypt, Base64, and CryptRox ciphertexts.
- **Dictionary Hash Cracking (`internal/hashcrack`)** — Tests candidate wordlists against supported one-way hashes with a one-keystroke default to `/usr/share/wordlists/rockyou.txt`.
- **Authenticated Encryption (`internal/cryptoengine` & `internal/kdf`)** — Password-based authenticated encryption powered by a custom pure-Go PBKDF2 key derivation implementation.
- **Pure-Go MD4 / NTLM Support (`internal/md4`)** — Self-contained MD4 implementation with unit tests, avoiding legacy/deprecated external crypto packages.
- **Cross-Platform Secure Prompts (`internal/passwordprompt`)** — Native terminal echo-masking for both Unix (Linux/macOS) and Windows without third-party terminal libraries.
- **Dual Workflow (`internal/cli`)** — Supports both single-command CLI execution and an interactive terminal session.

---

## 📁 Project Structure

```text
cryptrox/
├── main.go                           # Entry point
├── go.mod                            # Go module definition (zero external dependencies)
└── internal/
    ├── banner/                       # CLI banner and version header
    ├── cli/                          # Direct CLI flag parser & interactive terminal UI
    ├── cryptoengine/                 # Authenticated encryption & decryption engine
    ├── detect/                       # Heuristic hash, Base64 & ciphertext detection
    ├── hashcrack/                    # Wordlist cracking engine + unit tests
    ├── kdf/                          # PBKDF2 key derivation
    ├── md4/                          # Pure-Go MD4 implementation (for NTLM) + tests
    └── passwordprompt/               # OS-specific hidden password input (Unix & Windows)
