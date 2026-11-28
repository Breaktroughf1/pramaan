# Integration guide

## 1. Deploy the verifier

Run `pramaan serve` on a private network reachable only from your backend.

- **TLS:** terminate it at your load balancer or service mesh, or set `tlsCert`/`tlsKey`.
- **Secrets** are read from the environment only:

| Variable | Purpose |
|---|---|
| `PRAMAAN_API_KEYS` | Comma-separated bearer keys for your backend (≥ 32 characters each). Rotate by deploying old and new keys together. |
| `PRAMAAN_AUDIT_KEY` | 32-byte hex HMAC key for the audit chain. Needed to verify the log; store it in your KMS. |
| `PRAMAAN_STORE_KEY` | 32-byte hex AES-256-GCM key for the state snapshot. |

- **Storage:** the bundled store is single-instance. It keeps state in memory and in an encrypted snapshot (`dataDir/state.enc`). To run several instances, implement `store.Store` on your database. Every method must be atomic, and `TakeChallenge` must be single-use under concurrency.
- **Audit log:** `dataDir/audit.jsonl` is append-only and hash-chained. Ship it to your log archive, and record `GET /v1/audit/head` in a separate system on a schedule, so that rewriting the whole file is detectable.
- **Attestation status (required for Android):** save `https://android.googleapis.com/attestation/status` to the file named by `android.revocationsFile` and refresh it daily, for example with a cron job running `curl -fsSo /var/lib/pramaan/android-attestation-status.json https://android.googleapis.com/attestation/status`, then restart or reload Pramaan. It is how revoked or leaked attestation keys are detected. Pramaan refuses to start with Android enabled and no status file.

## 2. Configure app identity

**Android**
- `android.packages`: your application ID.
- `android.signers` (required): the SHA-256 of your release signing certificate. Without it a repackaged app would be accepted, so Pramaan refuses to start. With Play App Signing, use the certificate shown in Play Console. Run `keytool -printcert -jarfile app.apk` and remove the colons.
- `requireVerifiedBoot: true` rejects devices with unlocked bootloaders or custom ROMs.
- A key counts as user-authentication-bound only when the hardware requires a biometric or PIN for **every** use. A key created with an authentication timeout counts as possession only. The plugin always creates per-use keys.
- `requireStrongBox` limits binding to phones with a secure element. Many mid-range phones in India lack one, so start with `false` and watch the `securityLevel` distribution in the evidence pack.

**iOS**
- `apple.appIds`: `TEAMID.bundle.id`.
- Enable the App Attest capability. Set the entitlement environment to `production` for App Store builds; `allowDevelopment` accepts development builds.
- App Attest does not attest the Secure Enclave key's access-control flags. Set `trustDeviceAssertedUserVerification` only if you accept that iOS biometric binding is enforced by your own app code (the plugin always creates keys with `.biometryCurrentSet`).

## 3. Backend endpoints to expose to your app

Relay these, after authenticating the user's session yourself:

| App action | Your backend calls Pramaan |
|---|---|
| Start binding | `POST /v1/users/{user}/devices/challenge` |
| Finish binding | `POST /v1/users/{user}/devices` |
| Initiate payment | `POST /v1/transactions` (amount in paise, payee, payeeId, purpose) |
| Show payment | `GET /v1/transactions/{id}` → `payload` |
| Approve | `POST /v1/transactions/{id}/verify` |
| Lost phone / SIM change | `DELETE /v1/users/{user}/devices/{device}?reason=sim-change` |

All binary fields are unpadded base64url. Only execute the payment once `verify` returns `"approved": true`. A transaction approves at most once; replays return `409`.

## 4. App setup

**Android**
- Change `MainActivity` to extend `FlutterFragmentActivity` instead of `FlutterActivity`.
- Set `minSdk` 24 or higher. API 30+ gives per-use authentication with `AUTH_BIOMETRIC_STRONG`.
- Handle `PramaanKeyError.keyInvalidated`: biometric enrolment changed, so ask the user to bind again after re-authenticating them.

**iOS**
- Add `NSFaceIDUsageDescription` to `Info.plist`.
- Add the App Attest capability.

## 5. SIM-swap and device-change signals

Pramaan does not read SIM identifiers, which modern Android and iOS don't expose. Feed carrier or aggregator SIM-change signals into your backend and revoke devices (`DELETE …/devices/{id}`), or raise friction through `minFactors` per transaction by running separate policies.

## 6. Evidence for auditors

```bash
pramaan evidence --config pramaan.json --controls controls.json --out evidence.md
```

Fill in `controls.json` with the paragraph references your compliance team confirms. The pack reports:
- each control's implementation;
- statistics computed from the verified audit chain, such as "approvals with fewer than two categories: 0";
- denial reasons and the distribution of device security levels.
