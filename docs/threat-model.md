# Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| **SIM swap / OTP interception** | The primary factor is a hardware-bound device key, not SMS. SMS OTP is allowed only as an extra factor and never satisfies the transaction-binding rule. | SIM-change signals must come from your backend (carrier APIs). |
| **Malware or remote-access app approving a payment** | Every signature needs a fresh biometric in a system prompt (per-use auth). The prompt subtitle shows amount and payee. | Overlay attacks against the app's own screen. Use `FLAG_SECURE` and Play Integrity in the app. |
| **Social engineering ("approve this to receive money")** | The payload shows the payee name, VPA, purpose and amount; the user approves those exact bytes. | User judgement. Purpose text should say "You are paying". |
| **Amount or payee tampering between server and device** | The device signs the canonical payload, and the server verifies the signature over its own stored copy. A tampered amount fails (tested). | None in the protocol. |
| **Display spoofing with Unicode (RTL overrides, zero-width characters)** | Rejected by both server and client; never escaped. | Look-alike scripts (homoglyphs) are allowed. Show the payee VPA as well. |
| **Cloned or repackaged app** | Android attestation checks package name and signing-certificate digest; App Attest checks Team ID + bundle ID and the genuine-device certificate chain. | Runtime hooking on rooted devices; `requireVerifiedBoot` rejects unlocked bootloaders. |
| **Key extraction** | Keys are generated in StrongBox/TEE or the Secure Enclave and are non-exportable; software-backed Android keys are rejected. | Hardware vulnerabilities; the Google revocation list is honoured. |
| **Replay** | Challenges are single-use with expiry; a transaction is consumed on approval; concurrent verifies are serialised by a claim lease (tested with 8 parallel requests); TOTP steps and passkey counters must increase. | — |
| **MPIN guessing** | Weak-PIN rejection; server-side attempt counting with escalating lockout (5 tries, then 30 min, doubling); PBKDF2 hashing at rest. | A leaked store allows offline guessing of short PINs. Protect `PRAMAAN_STORE_KEY`. |
| **Phishing of passkeys** | Origin and rpId checks; challenge bound to the payload. | — |
| **Insider edits to audit history** | HMAC-chained log; `verify-log`; head hash exported to an external system. | Someone holding both the HMAC key and the file can rewrite history between exports. |
| **Compromised integrator backend** | Out of scope: the backend is trusted to authenticate users and assert user IDs. | Restrict Pramaan to the backend's network; rotate API keys. |
| **New device from a stolen account** | 24 h cooling period with a per-transaction limit; device-binding events are logged. | Tune the limits to your fraud data. |
