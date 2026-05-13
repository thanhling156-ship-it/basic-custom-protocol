# PREMIUM Auth — Custom Secure Authentication Protocol

A from-scratch implementation of a secure authentication protocol inspired by OAuth 2.0 and TLS, built to understand the mechanics behind modern auth systems rather than relying on libraries.

---

## Overview

This project simulates a 3-party authentication flow (User, App, Google) over raw TCP sockets, implementing handshake, session key exchange, token signing, and device binding from the ground up.

Built in 2 weeks while learning socket programming and cryptography simultaneously.

---

## Architecture

```
User ──── (1) request auth ────► App
User ◄─── (2) redirect config ── App
User ──── (3) connect + handshake + login ────► Google
User ◄─── (4) signed auth code ────────────── Google
User ──── (5) signed premium token ──────────► App
App  ──── (6) exchange code ─────────────────► Google
App  ◄─── (7) encrypted user info ─────────── Google
```

---

## What I Built From Scratch

**TLS-like Handshake**
- CA signs server certificate (public key + server name)
- Client verifies CA signature using PSS/SHA-256
- Client extracts server public key from cert
- Client generates ephemeral session key, encrypts it with server public key via RSA-OAEP
- All further communication encrypted with Fernet (AES-128-CBC + HMAC)

**Key Blinding (custom design)**
- Instead of sending a static device public key, the user computes: `pubsess = (SK + session_key) * G` on secp256k1
- Google derives the original public key via: `PK = pubsess - (session_key * G)`
- This means the public key presented to Google is different every session, preventing cross-session tracking (unlinkability)
- Google never stores a static list of public keys

**OAuth-like Authorization Code Flow**
- State parameter generated per session, stored server-side, deleted after use (prevents replay)
- Auth code bound to session via HS256 signing — code from one session cannot be transferred to another
- Device binding: auth code is tied to the device public key at issuance, final token requires RS256 signature from that device

---

## Security Analysis

**Against DoS / Public Key Reuse**
Key blinding makes each session's public key unique. An attacker cannot reuse a captured pubsess from a previous session because it is derived from an ephemeral session key they do not control.

**Against Auth Code Theft**
Even if an attacker intercepts the auth code, they cannot complete the exchange without:
1. The device private key (to produce the RS256 signature Google verifies)
2. The session key (to pass the HS256 check)

Stealing the encrypted password yields only ciphertext — useless without the session key.

**Against Login CSRF**
Classic CSRF attack: attacker logs in with their own account, generates a valid auth code, tricks the user into completing it.

Mitigation: Google signs the auth code token using the session key of the session that generated it. When the attacker's token reaches the user, the user attempts to verify it with their own session key — verification fails immediately because the token was signed with the attacker's session key, not the user's. This cryptographically proves the code was not generated in the user's session.

**Against MITM**
Two layers of protection:
1. Attacker must forge a CA signature (PSS/SHA-256) to substitute the server public key — computationally infeasible
2. Even if the session key is compromised, the attacker still cannot complete auth without the user's device private key to produce the final RS256 signature

---

## Tech Stack

- Python — socket, threading
- cryptography — RSA-OAEP, PSS, ECDSA (secp256k1)
- PyJWT — HS256, RS256, ES256K token signing
- Fernet — symmetric encryption for session data
- ecdsa — elliptic curve point arithmetic for key blinding

---

## What This Is Not

This is a proof-of-concept built for learning. It is not production-ready:
- No hardware attestation (device key lives in software)
- No rate limiting
- Auth codes have no expiry (intentional for load testing with Locust)
- Credentials are hardcoded for local testing

The goal was to understand *why* TLS, OAuth, and FIDO2 are designed the way they are — by building equivalent mechanisms independently and reasoning about their security properties.

---

## Comparison With Standards

| Concept | This Project | Standard Equivalent |
|---|---|---|
| Server cert verification | CA signature + PSS | TLS certificate chain |
| Session key exchange | RSA-OAEP | TLS key exchange |
| Auth code flow | Custom 3-party | OAuth 2.0 Authorization Code |
| Code-to-session binding | HS256 with session key | PKCE / c_hash in OIDC |
| Device binding | RS256 device key | FIDO2 / WebAuthn |
| Cross-session unlinkability | Key blinding on secp256k1 | Not in standard OAuth/FIDO2 |

The unlinkability property via key blinding is not present in standard OAuth or FIDO2 and was designed independently.
