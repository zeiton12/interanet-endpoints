# InTeraNet endpoint configuration (public fallback)

This repository is the permanent fallback address for InTeraNet clients.
When the usual InTeraNet domain is unavailable, installed applications fetch
`manifest.json` from here, verify its Ed25519 signature against a public key
embedded in the application, and connect to the authorized server address.

## Contents

| File | Purpose |
|---|---|
| `index.html` | Redirect page for browser visitors |
| `manifest.json` | Signed endpoint configuration (machine-readable fallback) |
| `keys/test-online.pub` | Public verification key for the SYNTHETIC test manifest |
| `validate.py` | Signature/schema/expiry validation |
| `.github/workflows/validate.yml` | CI validation on every push |

## Current status: SYNTHETIC TEST DATA

The manifest currently in this repository is signed with a **disposable test key**.
It exists to validate the delivery path end to end. It does not authorize production
clients, which trust only the production public key embedded in released builds.

## Verification

```
python validate.py manifest.json keys/test-online.pub
```

## Never published here

Private signing keys, application source code, credentials, environment files,
user data or operational logs. Signing happens offline; only the resulting signed
metadata is published.
