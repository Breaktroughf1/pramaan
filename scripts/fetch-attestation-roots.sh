#!/usr/bin/env bash
# Fetch the Apple App Attestation root and Google's attestation status list.
# Google's hardware attestation root certificates are published on
#   https://developer.android.com/privacy-and-security/security-key-attestation
# Copy them from that page into google-attestation-roots.pem, and compare
# fingerprints with a second source before trusting them.
set -euo pipefail
out="${1:-/etc/pramaan}"
mkdir -p "$out"
curl -fsSL -o "$out/Apple_App_Attestation_Root_CA.pem" \
  https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
curl -fsSL -o "$out/android-attestation-status.json" \
  https://android.googleapis.com/attestation/status
openssl x509 -in "$out/Apple_App_Attestation_Root_CA.pem" -noout -subject -fingerprint -sha256
echo "Refresh android-attestation-status.json daily (revoked attestation keys)."
