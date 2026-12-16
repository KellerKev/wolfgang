# Test data

## `attestation-vector.json`

A **public, test-only** cross-language interop vector for the per-request
attestation format (canonical JSON → SHA-256 → signature). Wolfgang (Python)
and gateway implementations (in Rust, for one) verify against these exact bytes.

The `rsa_private_key_pem` in this file is a throwaway key generated solely for
this vector. It protects nothing, is not used by any deployment, and is
**intentionally committed** — secret scanners flagging it are false positives.

**Never regenerate or edit this file.** Its value is that both implementations
agree on identical bytes; changing it silently breaks cross-language
compatibility checks.

## `oaa/`

An unchanged copy of the Open Agent Attestation test vectors (OAA's `vectors/`, CC0), read by
`tests/test_oaa_vectors.py` (Wolfgang's own code) and `tests/test_oaa_verifier.py` (the vendored
reference verifier, `wolfgang/plugins/malgra/oaa_verify.py`, which the ledger and receipt audit uses).
Do not edit these files: refresh them together with the verifier using
`pixi run oaa-sync <OAA checkout>`. `OAA_DIR=<OAA checkout> pixi run test` also checks that both
copies are byte-identical to that checkout. The RSA private key in `oaa/request-attestation.json`
is the same kind of throwaway test key as the one above.
