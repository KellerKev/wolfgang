# Knowledge: Common vulnerability classes

---
domain: security-review
relates-to: [code-review]
---

## Entry: Injection — untrusted input reaching an interpreter

```yaml
id: injection
importance: 0.95
tags: [security, injection, sql, command, path, sink]
connects-to: [validate-at-boundary]
```

Injection happens when user input is concatenated into a query/command/path interpreted
downstream. SQL: use **parameterized queries / bound params**, never f-strings or `+`.
OS command: avoid `shell=True` and string-built commands; pass argument lists. Path: a
user-supplied filename with `../` escapes the intended dir — resolve and confirm it stays
under a base path. Same shape for NoSQL, LDAP, template (SSTI), and XPath. The fix is
always: keep data as data (parameter/argument), never let it become code.

## Entry: Validate and encode at the boundary

```yaml
id: validate-at-boundary
importance: 0.85
tags: [security, validation, encoding, trust-boundary]
connects-to: [injection]
```

Decide the trust boundary and enforce it once, on the way in: validate type/shape/range,
**allowlist** over denylist, and encode/escape for the specific sink on the way out (HTML
escape for HTML, parameter for SQL, shell-quote only as a last resort). Don't rely on
client-side validation — it's a UX nicety, not a control. Reject early, fail closed.

## Entry: Broken access control (authn vs authz, IDOR)

```yaml
id: access-control
importance: 0.95
tags: [security, auth, authorization, idor, privilege]
connects-to: [secrets-handling]
```

Authentication (who are you) is not authorization (what may you do). The common, costly
bug is **missing object-level authorization** — IDOR: `GET /invoice/123` returns invoice
123 without checking it belongs to the caller. Verify every request both authenticates
*and* checks the subject may act on that specific object. Watch for privilege escalation
(role from a client-supplied field), and never trust hidden/disabled UI as a control.

## Entry: Secrets handling

```yaml
id: secrets-handling
importance: 0.9
tags: [security, secrets, keys, logging]
connects-to: [access-control]
```

Secrets don't belong in source, logs, error messages, URLs, or client code. Load them
from env or a secrets manager; keep them out of the repo via `.gitignore`. A secret that
ever hit a commit or a log is compromised — **rotate**, don't just delete. Scrub secrets
and PII from logs and exception traces. Verify TLS and certificate validation are on for
outbound calls.

## Entry: Dangerous deserialization & SSRF

```yaml
id: deserialization-ssrf
importance: 0.85
tags: [security, deserialization, ssrf, parsing]
connects-to: [injection]
```

Never deserialize untrusted data with `pickle`, `yaml.load` (use `safe_load`), or
language-native object serializers — they can execute code. Parse XML with external
entities disabled (XXE). **SSRF**: when the server fetches a user-supplied URL, an
attacker can target internal services / cloud metadata (`169.254.169.254`). Allowlist
destinations, resolve and re-check the host, and block link-local/private ranges.

## Entry: Crypto misuse

```yaml
id: crypto-misuse
importance: 0.8
tags: [security, crypto, hashing, passwords]
connects-to: [secrets-handling]
```

Don't roll your own crypto. Hash passwords with a slow, salted KDF (argon2/bcrypt/scrypt)
— never plain SHA/MD5. For symmetric encryption use an authenticated mode (AES-GCM), a
**unique nonce/IV per message**, never ECB. Use the platform's vetted library, verify
signatures/certs, and prefer constant-time comparison for secrets/tokens to avoid timing
leaks.
