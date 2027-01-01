# Secure Login One

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25820972.svg)](https://doi.org/10.5281/zenodo.25820972)

**Passwordless asymmetric authentication and server-secretless 2FA featuring a zero-knowledge server (`Sn`) and a 100% stateless offline authenticator (`D2`) powered by origin-bound `ECDH P-256 + ECIES`.**

**[Try the Live Interactive Demo](https://ib36.github.io/secure-login-one)** · **[Read the Technical Specification (PSEUDOCODE.md)](PSEUDOCODE.md)**

> **Security Notice:** The live demo runs directly in your browser using native Web Crypto API primitives and the official 2048-word English BIP-39 wordlist. Use it for evaluation and testing only: **never enter real seed phrases or production credentials**.

---

## The Idea & Security Philosophy (*Never-Never* + *Zero-Exposure* + *Stateless*)

Most authentication systems either store secrets on the server (passwords or hashes that leak if the server is breached) or rely on private keys locked inside commercial platform clouds.

**Secure Login One** (`v1.1.0`) builds on the **Never-Never** philosophy (*private keys are never hosted on servers and never hosted on online devices*), extending it with a **100% stateless cryptographic authenticator (`D2`)** and **browser-witnessed origin binding (`D1`)**:

* **Absolute Private Key Isolation (*Zero-Exposure*):** No private key—nor the root seed phrase—should **ever be stored, encrypted, decrypted, typed, copied, pasted, or mounted from external media (such as a USB flash drive)** on an online device (`D1`) or server (`Sn`). Simply "not saving a key to `D1`'s hard drive" is insufficient: keyloggers, clipboard sniffers, RAM scrapers, and compromised USB stacks can capture any secret that passes through `D1` even briefly.
* **Zero-Secrets Blind Server (`Sn`):** The server stores **only** the user's `ECDH P-256` Public Key (`{ kty, crv, x, y }`). If the server database is stolen, there are no passwords, no hashes, and no shared secrets to crack.
* **100% Stateless Offline Authenticator (`D2`):** Unlike traditional 2FA apps or persistent key-vault phones, `D2` stores **0 bytes** on disk. It reconstructs your P-256 private key on the fly in RAM from `(12 BIP-39 words + origin + username)`, decrypts the one-time challenge, then clears the inputs and drops its key references (JavaScript cannot guarantee physical memory erasure).
* **Air-Gapped Visual Interaction & Repurposed "Cold Vaults":** Physical data connections (USB, cables, data ports) are strongly discouraged to avoid hardware-level malware (such as BadUSB). Interaction remains strictly visual (QR code) plus manually typing the 8-character one-time response. Older mobile devices can be repurposed as permanently disconnected **"Cold Vaults"** (Wi-Fi, Bluetooth, GPS, and cellular disabled or physically removed)—and because `D2` is stateless, losing or breaking that device loses zero keys.
* **Cryptographic Anti-Phishing via Origin Witness (`D1`):** `D1` reads the active tab's real `window.location.origin` directly and bundles it into the QR. On a phishing domain (*Phishing Relay*), `D2` deterministically derives a different P-256 private key, causing `AES-GCM` to reject decryption without blacklists. **Condition:** the user must scan only QR codes shown by a trusted `D1` interface (in production, the extension's own popup), never one drawn inside a web page.
* **Sovereignty Over Commercial Passkeys:** Achieves asymmetric, phishing-resistant authentication without vendor lock-in to Apple, Google, or Microsoft clouds. One 12-word BIP-39 phrase on paper derives independent identities across all your sites.
* **The Server's Responsibility:** Users are often labeled the "weakest link" only because industry systems still force secrets into unsafe online environments. Infrastructure providers should support sovereign, server-secretless authentication.

---

## Universal Applications & Who Is It For?

This blueprint applies to:
* **Passwordless User Login** (eliminating passwords altogether).
* **True Two-Factor Authentication (2FA)** with zero TOTP seeds or secrets stored on the server.
* **Account Recovery & Identity Confirmation.**
* **Transaction & Action Signing** for Banking, Fintech, and Cryptocurrencies.

Designed for:
* **Security- and sovereignty-focused users** comfortable approving logins via a disconnected secondary device.
* **Multi-account isolation** under the same domain (e.g., `alex_personal` and `alex_work` deriving completely distinct P-256 keys from one seed).
* **Security researchers & developers** studying deterministic Web Crypto `ECDH P-256`, origin-bound `ECIES`, and origin-bound anti-phishing.

---

## Core Rules

1. **Strict Never-Never:** Private keys are derived offline on `D2` only and never touch `Sn` or `D1` (not even temporarily typed, copied, decrypted, or loaded via USB on `D1`).
2. **Stateless `D2` (`0` stored secrets):** Seed and private key are used in RAM during registration or decryption and are never saved. UI fields are cleared and references dropped (subject to JS garbage collection).
3. **Strict Server Validation & Anti-Takeover:**
   * Usernames are restricted to lowercase `a-z`, `0-9`, and `_` (`3–24` chars, no dots or hyphens) to prevent visual lookalike spoofing, and duplicate registrations are strictly rejected (no overwriting existing accounts).
   * The server validates every submitted Public Key: rejects any payload containing private scalar `d`, enforces 32-byte coordinates, and verifies the NIST P-256 curve equation (`y² ≡ x³ - 3x + b mod p`).
4. **Strict Transport & Ephemeral Challenges:** Unencrypted `http://` pages are blocked. Every 8-character challenge expires in `60s` and burns on the first verification attempt (valid or invalid), wiping the challenge UI from `D1`.

*(Full cryptographic details and step-by-step protocol flows are documented in [PSEUDOCODE.md](PSEUDOCODE.md)).*

---

## Threat Model & Honest Limits (`D1` as the Critical Surface)

No authentication protocol is magic if the online client device is rooted. This project explicitly states what it mitigates and where its boundaries lie:

| Threat Vector | What an Attacker Can Do | What Remains Protected |
| :--- | :--- | :--- |
| **Compromised Server (`Sn`)** | Read stored public keys `(x, y)` and usernames. | Zero passwords or hashes; cannot impersonate users or decrypt challenges without `D2`. |
| **Hostile Network / Phishing Relay (`S3`)** | Proxy live login challenges from a real site (`S1`) onto a fake domain. | `D1` puts the real browser `origin` into the QR; `D2` derives a mismatched key and decryption fails. Requires scanning only the trusted `D1` QR. |
| **Page that draws its own QR** | Request a real challenge, draw a QR claiming the real `origin`, and ask for the 8-character code. | **Not blocked by cryptography.** Only the user rule protects: never scan a QR drawn inside a web page. A page may also imitate the look of an extension popup. |
| **Physical Theft of `D2` (powered off)** | Forensically inspect `D2`'s entire flash storage. | **0 bytes stored:** no seed phrases, no private keys, and no site history exist on `D2`. |
| **Compromised `D1` (Malware / Rooted OS)** | **Weakest link:** can hijack an already-authenticated session cookie or forge the `origin` before drawing the QR. | The 12-word BIP-39 seed and private keys remain unexposed (never touch `D1`). `D2` prominently displays the target `origin` and `username` for visual inspection, and challenges expire in `60s`. |

**Design Trade-offs:**
* Requires deliberate out-of-band interaction (scanning a QR and typing 8 characters).
* Losing your 12-word seed with no physical backup means accounts cannot be recovered by any server.
* The current prototype (`v1.1.0`) simulates `S1..S4`, `D1`, and `D2` in browser memory for zero-backend inspection; reloading the tab resets the demo state. Its QR graphic is an illustrative preview, not a scannable code.

**Practical Perspective (In Plain Terms):**
* **Non-exclusive defense in depth:** This design is one proposal among many and does not need to operate as the sole authentication factor. For high-stakes logins, combining **2 or 3 heterogeneous verification channels** (for example, offline `D2` plus an independent channel such as hardened SMS carrying an encrypted challenge that `D2` transforms into a different response code, or even requiring **2 or 3 distinct public keys** on `Sn`) dramatically raises the cost of an attack.
* **Stateless as the strictest tier, not the only valid one:** Keeping `D2` 100% stateless (`0 bytes` stored) represents the highest security posture. Storing encrypted keys locally on a dedicated offline `D2` device protected by a PIN (as in `secure-login-one` v1) remains a practical trade-off—stepping down only one notch in physical exposure in exchange for everyday convenience.

---

## Repository Structure

* `index.html` — Interactive prototype UI (Server Inspector, Browser `D1`, Message Banner, Offline `D2`, and Protocol Principles).
* `app.js` — Cryptographic engine (`PBKDF2-SHA256`, `ECDH P-256` via `PKCS#8`, `HKDF-SHA256`, `AES-256-GCM` with `AAD`), server curve validation, and input sanitization.
* `wordlist-en.js` — Official English BIP-39 wordlist (2048 words).
* `PSEUDOCODE.md` — Formal protocol specification and rules (technical source of truth).
* `LICENSE` — MIT License.

---

## Roadmap

### Phase 1 — Specification & Self-Contained Prototype (Completed · v1.0.0 - v1.1.0)
* [x] **Stateless asymmetric core:** Deterministic `ECDH P-256` derivation on `D2`, full `ECIES` (`HKDF` + `AES-GCM` with `AAD`), and blind server `Sn`.
* [x] **Anti-phishing & strict validation:** Browser-witnessed origin injection, HTTP blocking, NIST P-256 curve validation on `Sn`, and anti-takeover username rules.
* [x] **Full Register & Sign-In lifecycle:** Multi-account domain isolation (`origin | username`), `60s` TTL challenges, and immediate UI clearing on `D1` and `D2`.
* [x] **v1.1.0:** Full BIP-39 checksum validation, fail-closed wordlist loading, neutral decryption errors, and stale public key protection.

### Phase 2 — Production Implementation & Hardening `D1` (Next)
* [ ] **Real Witness Extension (`D1`) & Minimal Blind Server (`Sn`):** Manifest V3 extension reading native tab origin and a lightweight backend storing Public JWKs only.
* [ ] **Hardening the weakest link (`D1`):**
  * **Read-only Live OS (Live CD/DVD/USB):** Boot `D1` from immutable media with no persistent disk (Tails OS style) and **active RAM wipe** on shutdown to prevent malware persistence.
  * **Hardware real-time RAM encryption:** Leverage CPU memory encryption (AMD SME/SEV, Intel TME/TDX) to protect `D1`'s active memory against physical and cold-boot attacks.
  * **Ephemeral / disposable VMs:** Isolate sensitive sessions inside per-context disposable virtual machines (Qubes OS style).
  * **"`D1` Blind Transmitter" model for critical operations:** Treat `D1` as an untrusted relay with zero authority over sensitive actions—`D2` signs/encrypts critical orders with zero knowledge, and `Sn` verifies the cryptographic signature/hash before executing.

### Phase 3 — `D2` Input Ergonomics & Ecosystem Projection (Planned)
* [ ] **Faster seed entry alternatives for `D2` (preserving ≥ 128-bit entropy):** Non-BIP-39 schemes would need their own validation profile, separate from the strict BIP-39 checksum.
  * *Standard BIP-39 4-char prefix autocomplete:* Type only the first 4 unique letters per word.
  * *Short-Word-2048 dictionary (3–4 letter English words):* Optional 1:1 bijective mapping keeping `11 bits` per word (`2048¹²`) for devices without autocomplete (weighing the higher 1-letter typo collision risk in short words).
  * *Zero-dictionary compact alphanumeric tokens:* Experimental schemes such as `12 × a00–z99` (~136 bits), `9 × a000–z999` (~132 bits), `8 × a0000–z9999` (~144 bits), or `8 × aa00–zz99` (~128.4 bits in 32 chars).
  * *Public BIP-39 QR Dictionary:* Numbered public QR sheets/cards (`0001..2048`) allowing `D2` to scan its 12 words via camera with zero keyboard typing.
* [ ] **Bidirectional projection (`secure-login-two`):** Combine stateless `D2` key derivation with QR-to-QR signed/encrypted responses when `D1` has a camera, enabling long challenges and transaction signing.

---

## Related Projects & References

* **[harmotus/secure-login-one](https://github.com/harmotus/secure-login-one):** Original *Never-Never* concept (v1 with persistent RSA keys on `D2`).
* **[harmotus/secure-login-two](https://github.com/harmotus/secure-login-two):** Bidirectional QR-to-QR variant where `D2` signs/encrypts responses back to `D1`.
* **[kiontex/kiontex.github.io](https://github.com/kiontex/kiontex.github.io):** *One Key at a Time*, sister zero-knowledge password manager architecture for legacy password-based sites.
* **[gg-in/gg-in.github.io](https://github.com/gg-in/gg-in.github.io):** *Genuine Gate*, personal sign-in launcher enforcing strict deny-by-default URL rules and anti-lookalike defenses.

---

## Credits & License

* **Author:** `IB36`
* **EDA Team:** Gemini · Claude · Alex
* **License:** Distributed under the [MIT License](LICENSE).
