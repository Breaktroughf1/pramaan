# Changelog

## v0.1.0 — 2026-11-28

First release.

### Added
- Go verifier:
  - Android Key Attestation and Apple App Attest verification.
  - WebAuthn passkeys, RFC 6238 TOTP and MPIN with lockout.
  - Canonical transaction payloads and a two-factor policy engine (categories, dynamic, transaction binding, new-device cooling).
  - Encrypted state snapshot, HMAC-chained audit log, HTTP API and evidence-pack generator.
- `pramaan_core` (Dart): payload parsing that matches the Go server byte for byte, Indian amount formatting, TOTP, and device-binding and approval flows.
- `pramaan_flutter`: Android Keystore + BiometricPrompt, and iOS Secure Enclave + App Attest.
- Cross-language test vectors.

### Distribution
- Signed release archives for Linux, macOS and Windows (amd64 and arm64) with SBOMs and SLSA provenance, a signed container image (`ghcr.io/breaktroughf1/pramaan`) and a Homebrew formula (`breaktroughf1/tap/pramaan`).

### Security
- Android attestation fails closed: `android.signers` and `android.revocationsFile` are required whenever Android attestation is enabled.
- An Android key with an authentication timeout no longer counts as user-authentication-bound, since it can sign without a fresh biometric or PIN.
- KeyMint's own security level must be TEE or StrongBox, not only the attestation security level.
- Built with Go 1.27.4; CI runs govulncheck, CodeQL and OpenSSF Scorecard.
