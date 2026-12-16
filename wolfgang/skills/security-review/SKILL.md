---
name: security-review
description: >-
  Review a change or codebase for security vulnerabilities — injection, broken
  auth, secrets, unsafe deserialization, SSRF, crypto misuse, and risky
  dependencies. Use when the user asks for a security review, to harden code, or
  to check for vulnerabilities before shipping.
  Triggers: security review, vulnerability, injection, sql injection, secrets, auth, authorization, SSRF, exploit, harden, CVE, sanitize
allowed-tools:
  - read
  - grep
  - glob
  - bash
  - recall
---

# Security Review

Review code for exploitable weaknesses — a security lens that complements the
line-level `code-review` skill. Default to the attacker's mindset: *where does
untrusted input reach a dangerous sink?*

## Workflow

1. **Get the change / scope.** `git diff` for a change, or the named files/areas.
   Identify trust boundaries: what's user-controlled (request params, headers,
   file uploads, env, third-party responses) and where it flows.
2. **Trace untrusted input to sinks.** For each dangerous sink, confirm input is
   validated/escaped/parameterized *before* it arrives.
3. **Check the high-impact classes** (below), prioritising anything on a request path
   or handling secrets/PII.
4. **Report** each finding as: location, the vulnerability class, a concrete exploit
   sketch, severity (critical/high/medium/low), and the fix. Don't invent issues — if
   the change is clean, say so. Recall prior facts with
   `recall(scope="skill:security-review", query=...)`.

## What to look for

- **Injection** — SQL/NoSQL (use parameterized queries, never string-built SQL),
  OS command (`shell=True`, string concatenation into `exec`), path traversal
  (`../`), template/SSTI, and log injection.
- **AuthN/AuthZ** — missing/weak authentication, missing object-level authorization
  (IDOR: can user A read user B's record?), privilege escalation, trusting client-side
  checks.
- **Secrets** — keys/tokens/passwords in code, logs, error messages, or commits;
  secrets sent to third parties. Recommend env/secret-manager + rotation.
- **Unsafe deserialization / parsing** — `pickle`, `yaml.load`, eval-like calls on
  untrusted data; XML external entities (XXE).
- **SSRF & open redirects** — server fetching a user-supplied URL; validate/allowlist hosts.
- **Crypto misuse** — home-rolled crypto, ECB mode, static IV/nonce, weak/absent
  hashing for passwords (use argon2/bcrypt/scrypt), missing TLS/cert verification.
- **Web** — XSS (unescaped output), CSRF (state-changing GET / missing token), insecure
  cookies (no `HttpOnly`/`Secure`/`SameSite`), CORS misconfig (`*` with credentials).
- **Dependencies** — known-vulnerable or unpinned packages; suggest an audit
  (`pip-audit`, `npm audit`, `cargo audit`) via the `bash` tool when appropriate.

## Rules

- This is **read-only analysis** — do not write exploits against live systems or exfiltrate
  data. Report and recommend fixes; don't introduce backdoors or weaken controls.
- Severity reflects exploitability × impact on a real deployment, not theoretical purity.
- Lead with the must-fix items; group by severity.
