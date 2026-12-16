"""Wolfgang guard service: the customer's own AI check, with signed verdicts.

Runs headless next to a model the customer hosts (vLLM, Ollama, LM Studio, any OpenAI-compatible
endpoint) and is reached by Malgra through the customer's tunnel. Every answer it gives is a JWT
signed with the customer's own RSA key, bound to the exact request it judged (prompt_sha256, the
canonical-JSON contract of OAA specs/00 and vectors/request-attestation.json) and, on the answer path, to the
exact response it returned (output_sha256). Malgra and Wolfgang accept a verdict or a private
answer only when that signature verifies — an unsigned answer from a model nobody can see proves
nothing; a signed one can be checked offline, like the rest of the ledger.

    wolfgang guard init  --dir ~/.wolfgang/guard      # key pair + example config
    wolfgang guard serve --config ~/.wolfgang/guard/guard.toml

Endpoints: POST /v1/guard/evaluate, POST /v1/chat/completions, POST /v1/messages,
GET /v1/guard/health. Never logs request or response text.
"""
VERSION = "guard-1"
CHECK_NAME = "customer.guard"
# The health answer's token type: never a verdict (OAA specs/11 §7).
HEALTH_TYP = "oaa-guard-health+jwt"
