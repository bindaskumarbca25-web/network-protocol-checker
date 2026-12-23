# Network Protocol Compliance Checker

I built this Python CLI tool to check whether a network service properly follows core networking and security protocols across multiple layers—from DNS and TCP handshakes up to TLS certificates and application banners.

It runs using only the Python standard library (no `pip install` needed) and outputs either a readable report or JSON with exit codes (`0` for compliant/warnings, `1` for non-compliant).

## What It Checks
- **Network:** IP literal validation and DNS resolution (IPv4-preferred)
- **Transport:** TCP handshake timing/errors and basic UDP probing
- **Security (TLS):** Protocol version, cipher strength, optional weak cipher enumeration (`--enumerate-ciphers`), certificate trust/expiry, and key size/signature algorithm checks via a minimal DER/X.509 parser
- **Application:** HTTP/HTTPS status line, CRLF endings, header syntax, security headers, and `TRACE` method checks, plus banner checks for SSH, SMTP, and FTP

## Requirements
- Python 3.10+

## How to Run

```bash
# Auto-detect protocol by port
python3 proto_check.py example.com 443

# Check weak TLS ciphers and get JSON output
python3 proto_check.py example.com 443 --enumerate-ciphers --json

# Specify protocol and timeout manually
python3 proto_check.py 127.0.0.1 22 -P ssh -t 5
