# smtp_capture

Rogue SMTP listener that captures SMTP AUTH credentials. Built for **MFP / printer SMTP pass-back** testing (and any app or device with a configurable SMTP server) during authorized penetration tests.

## Features
- Captures **AUTH PLAIN** (with or without initial response) and **AUTH LOGIN**
- Decodes base64 automatically; falls back to raw cleartext for non-standard clients
- Logs decoded **and** raw wire values to `smtp_creds.txt`
- Handles HELO/EHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT so device "Test" buttons succeed
- **STARTTLS** (`--starttls`) and **implicit TLS / SMTPS** (`--implicit`), self-signed cert auto-generated
- Permissive TLS (TLS 1.0+, weak ciphers) for old embedded devices
- Multi-threaded, runs until Ctrl-C
- Message bodies are read and discarded, never written to disk

## Usage
```
sudo python3 smtp_capture.py                       # port 25, plaintext
sudo python3 smtp_capture.py -p 587 --starttls     # submission + STARTTLS
sudo python3 smtp_capture.py -p 465 --implicit     # SMTPS
```

| Option | Description |
|---|---|
| `-p, --port` | Listen port (default 25) |
| `-l, --listen` | Bind address (default 0.0.0.0) |
| `--starttls` | Advertise/support STARTTLS |
| `--implicit` | TLS from the first byte (465 / "SSL") |
| `--cert`, `--key` | Use your own cert/key |
| `-o, --outfile` | Creds log (default `smtp_creds.txt`) |

## MFP pass-back workflow
1. Log into the MFP web admin. **Screenshot** the current SMTP settings.
2. Start the listener with the **same port and security** the device uses.
3. Change **only** the SMTP server address to your IP. Leave username/password alone.
4. Click "Test Connection" / "Send Test Email", or run a scan-to-email job.
5. Watch for `[+] CREDS CAPTURED`.
6. **Restore** the original SMTP server address.

### Reading the results
| What you see | Meaning |
|---|---|
| EHLO + AUTH | Creds captured |
| MAIL FROM, no AUTH | SMTP auth disabled on the device |
| Empty user/pass | Firmware cleared the stored password when the server changed |
| No connection | Firewall, port conflict (`ss -ltnp \| grep :25`), routing, or hostname-only config |
| TLS handshake failed | Device may validate certs; try plaintext on 25 |

### Gotchas
- POP-before-SMTP devices send creds to POP3/110, not SMTP.
- Only PLAIN/LOGIN are advertised. If a device insists on NTLM, use Responder.
- Check LDAP/address-book settings too. LDAP pass-back often yields a domain service account.

## Requirements
Python 3.8+, `openssl` (only for `--starttls` / `--implicit` cert generation). No third-party packages.

## Disclaimer
For authorized security testing only. Only use against systems you have explicit written permission to test.
