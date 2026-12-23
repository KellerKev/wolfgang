# Test vectors

Dedicated to the public domain: [CC0 1.0](LICENSE). Copy them into any implementation.

The cross-language contract for every format in `specs/`. **Never edit these files by hand.**

- Every key in them is public and test-only. Secret scanners that flag them are reporting false
  positives.
- `make_vectors.py` writes every file except `smcp-v4.json`, and it is deterministic: running it
  again must reproduce every byte (the test suite checks this). A diff means the contract changed,
  which is a breaking change (specs/00 §7).
- `request-attestation.json`: its body, claims and test key pair are fixed inputs, first produced
  jointly by the Python and Rust implementations; `make_vectors.py` derives its canonical form,
  hash and token from them again.
- `smcp-v4.json` is the same file as SMCP's own `tests/smcp_v4_vectors.json`, copied verbatim.
- `tree/expected.json` holds, under `known_answers`, values this repository did not make: the
  RFC 6962 tree hashes of the Certificate Transparency reference test leaves, and the example note
  and verifier key of c2sp.org/signed-note. The tree code is tested against them.
- Vectors of one version never change in a later one. What a version adds comes as new files
  (`tree/`, `key-commitment/`, `cose.json` and `split-signer-1.3.json` for OAA 1.3,
  `receipt-1.4.json` for OAA 1.4, `governance-statement-1.5.json` for OAA 1.5).
