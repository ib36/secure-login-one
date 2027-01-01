# Secure Login One — Protocol Specification & Pseudocode (v1.1.0)

> **Note:** This document is the formal functional and cryptographic specification for **Secure Login One** (`https://github.com/ib36/secure-login-one`), aligned with the live self-contained prototype at [https://ib36.github.io/secure-login-one](https://ib36.github.io/secure-login-one) (`index.html`, `app.js`, and `wordlist-en.js`), inspired by the *Never-Never* concept from [harmotus/secure-login-one](https://github.com/harmotus/secure-login-one).

---

## 1. System Actors

| Actor | Role & Scope | What It Stores | What It NEVER Knows / Stores |
| :--- | :--- | :--- | :--- |
| **`D2`** (Offline Stateless Authenticator) | Air-gapped device (camera + screen + RAM-only crypto engine). Derives keys on the fly from the user's 12-word BIP-39 phrase. | **0 bytes persistently.** Nothing is written to disk between sessions. Seed and derived private keys are used in RAM only. | Retains no seed words, private keys, or domain lists after completing an operation. |
| **`D1`** (Online Browser / Origin Witness) | Untrusted online client/browser tab. Reads the real active tab `window.location.origin` directly and bundles it with `Sn`'s challenge into a unified QR. | Active session state only; clears QR, challenge payload, and input fields from screen and memory immediately upon response submission. | Never sees the user's BIP-39 seed or ECDH private keys. |
| **`Sn`** (Blind Zero-Secrets Server) | Authentication server (`S1`, `S2`, etc.). Isolates accounts per `origin \| username`. | Only valid EC NIST P-256 **Public Keys** (`{ kty, crv, x, y }`) per username, plus ephemeral single-use login challenges (`60s` TTL). | Never sees seed phrases, private keys, shared secrets, passwords, or password hashes. |

---

## 2. Core Security Rules

1. **Never-Never model:** Private keys are generated strictly offline on **`D2`** and **never** touch server **`Sn`** or online browser **`D1`**.
2. **100% Stateless `D2`:** `D2` stores zero secrets on disk. Every keypair is deterministically reconstructed in RAM from `(Seed + origin + username)` and its references are dropped after use (JavaScript cannot guarantee physical memory erasure).
3. **Browser-witnessed origin binding (Cryptographic anti-phishing):**
   - Unencrypted `http://` pages are rejected immediately by `D1`.
   - `D1` injects the active browser tab's true `origin` into the QR—never trusting an origin string claimed by the server.
   - On a phishing domain (`S3`), `D2` derives a different P-256 private scalar for the fake origin, causing ECDH, HKDF `info`, and AES-GCM `AAD` to fail without any domain blacklist.
   - **Condition:** the user scans only QR codes shown by a trusted `D1` interface, never one drawn inside a web page. A page can draw its own QR claiming a legitimate origin; cryptography alone does not block that.
4. **Strict server validation & anti-takeover:**
   - Usernames must match `^[a-z0-9_]{3,24}$` (lowercase `a-z`, `0-9`, and `_` only, preventing dot/hyphen homograph tricks).
   - Registration strictly rejects duplicate usernames (no overwriting or deleting existing accounts).
   - The server validates every submitted Public Key (rejects private key property `d`, enforces 32-byte `x`/`y` coordinates, verifies the NIST P-256 curve equation, and confirms WebCrypto import).
5. **Single-use, short-lived challenges (`60s` TTL):** Every login challenge expires after 60 seconds and is burned immediately on the first submission attempt (whether valid or invalid), while `D1` clears the challenge UI from screen and RAM.

---

## 3. Cryptographic Primitives & Key Derivation

All client- and server-side cryptography in the prototype uses the native **Web Crypto API**:

1. **Root Entropy (BIP-39 English Mnemonic):**
   - Standard 2048-word English BIP-39 wordlist (`wordlist-en.js`, `BIP39_EN`).
   - 12 words encode `128 bits` of random entropy plus a `4-bit` SHA-256 checksum (standard BIP-39).
   - `D2` rejects words outside the list and phrases with a wrong checksum (catches most typos, about 15/16 of random substitutions).
   - If the 2048-word list does not load, the demo is disabled.

2. **Deterministic ECDH P-256 Key Derivation (`deriveP256FromSeed`):**
```text
cleanUser = lowercase(trim(username))

rawBits = PBKDF2-SHA256(
  password   = UTF8(normalizedSeedPhrase),
  salt       = UTF8("SLO-v1|" + origin + "|" + cleanUser),
  iterations = 200000,
  length     = 384 bits
)

// 384-bit reduction mod (N - 1) keeps modular bias negligible (< 2^-128)
scalar  = (BigInt(rawBits) mod (P256_N - 1)) + 1

// Wrap 32-byte scalar into standard ASN.1 PKCS#8 DER for NIST P-256
pkcs8   = PKCS8_P256_HEADER || scalar_32_bytes

// Native WebCrypto computes affine public point (x, y) in constant time
tmpKey    = WebCrypto.importKey("pkcs8", pkcs8, ECDH_P256, extractable=true)
jwk       = WebCrypto.exportKey("jwk", tmpKey)
publicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true }
delete jwk.d

// Non-extractable private key handle for immediate RAM use only
privKey = WebCrypto.importKey("pkcs8", pkcs8, ECDH_P256, extractable=false)
```

3. **ECIES Challenge Encryption (`Sn`) & Decryption (`D2`):**
```text
// Ephemeral key agreement
sharedBits = ECDH(ephemeralPriv, userPub, 256 bits)   // on Sn (or userPriv, epk on D2)

aesKey = HKDF-SHA256(
  ikm  = sharedBits,
  salt = 0x00 * 32,
  info = UTF8("SLO-v1-ECIES|" + origin + "|" + cleanUser + "|" + epk.x + "|" + epk.y)
) -> AES-256-GCM

iv = random 96 bits
ct = AES-256-GCM-Encrypt(aesKey, iv, plaintext=UTF8(code8), AAD=UTF8(origin + "|" + cleanUser))
```
> **Triple domain & account binding:** `origin` and `username` are bound inside (1) the PBKDF2 salt for P-256 key derivation, (2) the HKDF `info` context for ECIES, and (3) the AES-GCM `AAD` tag.

---

## 4. Server Public Key Validation (`validatePublicJwkOnServer`)

Before accepting any registration, `Sn` enforces:
```text
1. Payload size <= 600 chars; valid non-array JSON object; reject "__proto__" / "constructor".
2. MUST NOT contain private scalar `d` (if `d !== undefined` -> REJECT immediately).
3. MUST have `kty == "EC"` and `crv == "P-256"`.
4. `x` and `y` MUST match base64url 32-byte format (`/^[A-Za-z0-9_-]{43}$/`) and decode to 32 bytes each.
5. Range check: `0 < x < P256_P` and `0 < y < P256_P`.
6. Curve check: `(y^2) mod P256_P == (x^3 - 3x + P256_B) mod P256_P`.
7. Native import check: `WebCrypto.importKey("jwk", cleanJwk, ECDH_P256)` succeeds.
```

---

## 5. Protocol Flows (Pseudocode)

### Flow A — New Account Registration (`D2 Create Account` → `D1 Register` → `Sn`)
```text
1. On D1 (Browser):
     - User selects a legitimate HTTPS server (e.g., S2: https://mail.example) and clicks "Register".
     - HTTP origins and simulated phishing domains are rejected.

2. On D2 (Offline Authenticator · Create Account):
     - User enters/generates 12 BIP-39 words, verifies the exact HTTPS `origin` and desired `username`
       (highlighted with an explicit visual warning box to prevent registering on a wrong site/user).
     - D2 validates the BIP-39 checksum and `username` against `^[a-z0-9_]{3,24}$`.
     - If `origin` or `username` changes afterwards, the derived public key is discarded.
     - D2 runs `deriveP256FromSeed(seed, origin, username)` -> `{ privKey, publicJwk }`.
     - D2 drops `privKey`, clears the seed input, and outputs ONLY `publicJwk`.

3. Transfer & Server Storage (D2 -> D1 -> Sn):
     - User copies `username` and `publicJwk` into D1's Register form and submits to `Sn`.
     - `Sn` checks:
         a. `origin` is HTTPS and `username` matches `^[a-z0-9_]{3,24}$`.
         b. `username` does NOT already exist on `Sn` (if taken -> REJECT, never overwrite).
         c. `validatePublicJwkOnServer(publicJwk)` passes all 7 checks.
     - `Sn` stores `serverDB[origin][username] = cleanJwk` (Public Key only).
```

### Flow B — Passwordless Login (`D1 Sign In` → `D2 Decrypt Login` → `Sn Verify`)
```text
1. Request Challenge (D1 -> Sn):
     - D1 checks `origin` starts with `https://` and a registered `username` is selected.
     - `Sn` looks up `userPub = serverDB[targetOrigin][username]`.
     - `Sn` generates random 8-character code from 32-char unambiguous alphabet (`~40 bits`).
     - `Sn` generates ephemeral ECDH P-256 pair `(ephPriv, epk)`, computes `aesKey` via ECDH + HKDF,
       encrypts `code` with AES-256-GCM (`AAD = targetOrigin + "|" + username`), and discards `ephPriv`.
     - `Sn` stores `activeChallenge = { origin: targetOrigin, user, code, expiresAt: now + 60s }`
       and returns `{ epk, iv, ct }` to D1.

2. Witness QR Assembly (D1):
     - D1 reads its real browser `origin` and constructs unified QR:
         `QR = { origin: d1Origin, user, epk, iv, ct }`.

3. Stateless Decryption (D2 · Decrypt Login):
     - User scans QR into D2 and enters their 12 BIP-39 words.
     - D2 strictly validates QR JSON structure (`parseAndValidateQrPayload`: HTTPS URL, valid `user`,
       valid 32-byte `epk`, 12-byte `iv`, valid `ct`).
     - D2 displays explicit confirmation: "Authorizing: <qr.origin> · User: <qr.user>".
     - D2 runs `deriveP256FromSeed(seed, qr.origin, qr.user)` in RAM -> `{ privKey }`.
     - D2 computes `sharedBits = ECDH(privKey, qr.epk)`, immediately drops `privKey = null`,
       derives `aesKey` via HKDF, and attempts AES-GCM decryption (`AAD = qr.origin + "|" + qr.user`).
     - D2 clears `seed` and `qr` from the UI regardless of success or failure.
     - IF `qr.origin` was a phishing site (e.g., S3 relaying S1's challenge):
         AES-GCM authentication FAILS -> "DECRYPTION FAILED" (wrong seed, username, or origin mismatch).
     - ELSE:
         D2 displays the 8-character code.

4. Verification & Cleanup (D1 -> Sn):
     - User enters the 8-character code into D1 and submits.
     - `Sn` checks: `activeChallenge != null && now <= expiresAt && input == activeChallenge.code`.
     - Regardless of success or failure:
         a. `Sn` immediately burns `activeChallenge` (single-use).
         b. D1 immediately wipes QR, challenge state, and code input from screen and RAM.
```

---

## 6. Prototype Simulation vs. Production Notes

The live demo at `https://ib36.github.io/secure-login-one` runs 100% locally in a single browser tab so anyone can audit and test every flow without deploying a backend:

- **Pre-configured servers:** `S1` (`https://bank.example`) is pre-seeded with `alex_personal` and `alex_work` from a random session `Demo Seed` for immediate login testing; `S2` (`https://mail.example`) starts empty (`0` users) to test fresh registration; `S3` (`https://bank-phish.example`) simulates a live Phishing Relay forwarding challenges from `S1`; `S4` (`http://bank.example`) demonstrates strict unencrypted HTTP blocking.
- **Demo convenience helpers:** `Demo Seed` (simulates the user's offline paper backup without storing it inside `D2`), `Simulate Camera`, `Server Internal Data` inspector, and `Reset Demo` exist exclusively for single-tab evaluation.
- **Production deployment:** In production, `D2` runs on a dedicated air-gapped device (or offline PWA/app) with a real camera scanner, `D1` is a minimal browser extension reading `window.location.origin` to render a real scannable QR code inside its own popup, and `Sn` runs behind TLS storing Public Keys in a standard database.
