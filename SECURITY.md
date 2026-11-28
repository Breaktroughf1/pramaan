# Security policy

Pramaan is security-critical authentication code. Please report vulnerabilities privately with GitHub's **Report a vulnerability** button. Do not open public issues for them.

We aim to acknowledge reports within 3 working days and to fix critical issues within 14 days.

In scope:

- **Attestation:** verification bypasses (chain, challenge, app identity, security level).
- **Signatures:** forgery or acceptance of a signature over different payload bytes.
- **Policy:** errors that approve with fewer than the configured factor categories.
- **Replay and concurrency:** races that approve twice; challenge reuse.
- **Audit log:** tampering that `verify-log` does not detect.
- **Mobile plugins:** paths that sign without a fresh user authentication.

Pramaan has not yet had an independent audit. Do not deploy it to production before one.
