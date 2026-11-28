# Changelog

## [Unreleased]

### Added
- Go verifier:
  - Android Key Attestation and Apple App Attest verification.
  - WebAuthn passkeys, RFC 6238 TOTP and MPIN with lockout.
  - Canonical transaction payloads and a two-factor policy engine (categories, dynamic, transaction binding, new-device cooling).
  - Encrypted state snapshot, HMAC-chained audit log, HTTP API and evidence-pack generator.
- `pramaan_core` (Dart): payload parsing that matches the Go server byte for byte, Indian amount formatting, TOTP, and device-binding and approval flows.
- `pramaan_flutter`: Android Keystore + BiometricPrompt, and iOS Secure Enclave + App Attest.
- Cross-language test vectors.
