# 🔐 CryptRox

![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen?style=flat)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat)

**Hashes, Base64 & Authenticated Encryption — straight from your terminal.**

CryptRox is a lightweight, zero-dependency CLI cryptographic and hash analysis toolkit written in pure Go. Pass a string or file via command-line flags or launch the guided interactive mode to auto-detect formats, run wordlist attacks, encode/decode Base64, or encrypt payloads with password-based authenticated encryption.

---

## ✨ Features

- **Smart Pattern Detection** — Automatically identifies MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, bcrypt, Base64, and CryptRox ciphertexts.
- **Dictionary Hash Cracking** — Tests candidate wordlists against one-way hashes with a single-keystroke default to `/usr/share/wordlists/rockyou.txt`.
- **Authenticated Encryption** — Password-based authenticated encryption and decryption powered by a custom pure-Go PBKDF2 key derivation engine.
- **Pure-Go MD4 / NTLM Engine** — Self-contained MD4 implementation with unit tests, avoiding deprecated external crypto libraries.
- **Cross-Platform Masked Prompts** — Native hidden password input for Linux, macOS, and Windows without third-party terminal dependencies.
- **Dual Workflow** — Supports both single-command CLI execution and a guided interactive terminal session.

---

## 🚀 Installation

### Build from Source

```bash
# Clone the repository
git clone [https://github.com/](https://github.com/)<your-username>/cryptrox.git
cd cryptrox

# Build the binary
go build -o cryptrox .
```

### Install Globally (Optional)

```bash
# Linux / macOS
sudo mv cryptrox /usr/local/bin/

# Or install directly via Go
go install .
```

### Run Without Building

```bash
go run main.go
```

---

## 🛠️ Commands & Usage

> **Note:** Run `cryptrox --help` to view the exact flag definitions and shorthands compiled in your local build.

### 1. Interactive Mode

Launch CryptRox with no arguments to enter the guided terminal UI:

```bash
cryptrox
```

```text
   ______                 __  ____            
  / ____/______  ______  / /_/ __ \____  _  __
 / /   / ___/ / / / __ \/ __/ /_/ / __ \| |/_/
/ /___/ /  / /_/ / /_/ / /_/ _, _/ /_/ />  <  
\____/_/   \__, / .___/\__/_/ |_|\____/_/|_|  
          /____/_/                            

   🔐 CryptRox v1.0.0
   ⚡ Engine: Hashes · Base64 · Authenticated Crypto
========================================================================

[+] Enter Input (string or file path): 5d41402abc4b2a76b9719d911017c592
[i] Pattern matched -> MD5 Hash (32-char hex · one-way)

[+] Attempt dictionary attack? [Y/n]: y
[+] Wordlist Path (Default: /usr/share/wordlists/rockyou.txt): 
[i] Using default wordlist -> /usr/share/wordlists/rockyou.txt

[*] Cracking MD5 hash...
[+] 🎯 Match Found (0.04s · 14,209 candidates):
    hello
```

---

### 2. Auto-Detect & Analyze

Pass any string or file directly to let CryptRox identify the format automatically:

```bash
# Analyze a hash, Base64 string, or CryptRox ciphertext
cryptrox "5d41402abc4b2a76b9719d911017c592"

# Analyze contents of a file
cryptrox -f payload.txt
```

---

### 3. Hashing & Base64

```bash
# Generate hashes from plain text
cryptrox --hash sha256 "secret-message"
cryptrox --hash md5 "pratham"
cryptrox --hash ntlm "Password123"
cryptrox --hash bcrypt "admin"

# Base64 encode & decode
cryptrox --encode base64 "hello world"
cryptrox --decode base64 "aGVsbG8gd29ybGQ="
```

---

### 4. Authenticated Encryption & Decryption

Encrypt and decrypt strings or files using password-based key derivation (PBKDF2):

```bash
# Encrypt plain text (prompts securely for password)
cryptrox --encrypt "sensitive payload"

# Decrypt a CryptRox ciphertext
cryptrox --decrypt "Q1JYMQAA..."

# Encrypt or decrypt a file
cryptrox --encrypt -f secrets.txt -o secrets.crx
cryptrox --decrypt -f secrets.crx -o secrets.txt
```

---

### 5. Dictionary Hash Cracking

```bash
# Crack a hash using the default wordlist (/usr/share/wordlists/rockyou.txt)
cryptrox --crack "5d41402abc4b2a76b9719d911017c592"

# Crack using a custom wordlist and explicit hash type
cryptrox --crack --type ntlm -w /path/to/wordlist.txt "8846f7eaee8fb117ad06bdd830b7586c"
```

---

### 6. Help, Version & Testing

```bash
# Display all CLI flags and usage examples
cryptrox --help

# Show version information
cryptrox --version

# Run unit tests (MD4 & hash cracking suite)
go test -v ./...
```

---

## 📋 Supported Formats

| Format | Auto-Detection | Generate / Encode | Crack / Decrypt |
| :--- | :---: | :---: | :---: |
| **MD5** | ✅ | ✅ | ✅ (Wordlist) |
| **SHA-1 / 224 / 256 / 384 / 512** | ✅ | ✅ | ✅ (Wordlist) |
| **NTLM (MD4)** | ✅ | ✅ | ✅ (Wordlist) |
| **bcrypt** | ✅ | ✅ | ✅ (Wordlist) |
| **Base64** | ✅ | ✅ | ✅ (Decode) |
| **CryptRox Ciphertext** | ✅ | ✅ | ✅ (Password) |

---

## 📁 Project Structure

```text
cryptrox/
├── main.go                           # Application entry point
├── go.mod                            # Go module file (zero external dependencies)
└── internal/
    ├── banner/                       # CLI banner and version header
    ├── cli/                          # Direct CLI flag parser & interactive terminal UI
    ├── cryptoengine/                 # Authenticated encryption & decryption engine
    ├── detect/                       # Heuristic hash, Base64 & ciphertext detector
    ├── hashcrack/                    # Dictionary cracking engine + unit tests
    ├── kdf/                          # Pure-Go PBKDF2 key derivation
    ├── md4/                          # Pure-Go MD4 implementation (for NTLM) + tests
    └── passwordprompt/               # OS-specific hidden password input (Unix & Windows)
```

---

## ⚠️ Disclaimer

CryptRox is intended for educational purposes, cryptography learning, CTF competitions, and authorized security testing. Never attempt to crack hashes or decrypt data without explicit permission.

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.
