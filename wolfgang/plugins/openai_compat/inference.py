"""OpenAI-compatible chat inference: local (Ollama/LM Studio/vLLM), hosted
OpenAI- or Anthropic-compatible endpoints, the malgra encrypted channel, and any
hosted endpoint whose auth header a provider plugin supplies via the host hook.

Moved out of app.py; app keeps same-named shims. App-core helpers, state, and the
sibling stream helpers are referenced as ``app.X`` at call time so test
monkeypatching (app._call_openai_streaming, app.requests, …) applies. malgra and
any provider auth are reached lazily so they stay optional.
"""
from __future__ import annotations

import json
import time

from wolfgang import app



def _apply_reasoning(payload: dict, cm: dict) -> None:
    """A reasoning model (`reasoning = true` on its entry: OpenAI's o-series and GPT-5, gpt-oss)
    takes `max_completion_tokens` instead of `max_tokens`, only its default temperature, and a
    `reasoning_effort`: the entry's own, else `/think effort` ([harness] thinking_effort)."""
    effort = cm.get("reasoning_effort")
    if not cm.get("reasoning") and not effort:
        return
    payload["max_completion_tokens"] = payload.pop("max_tokens")
    if cm.get("temperature") is None:
        payload.pop("temperature", None)
    if not effort:
        try:
            effort = app.get_harness_setting("thinking_effort")
        except Exception:
            effort = None
    if str(effort or "").lower() in ("minimal", "low", "medium", "high"):
        payload["reasoning_effort"] = str(effort).lower()

def call_openai_compatible(messages, system_prompt, stream_callback=None, cancel_flag=None, render_queue=None):
    """Call a self-deployed model via an OpenAI-compatible API."""
    if not app.requests:
        raise Exception("requests library not installed")

    model_name = app.get_current_model()
    cm = app.get_custom_model(model_name)
    if not model_name:
        raise Exception("No model is configured yet. Run /setup, or add one with "
                        "/custom add <name> <endpoint> [model_id].")
    if not cm:
        raise Exception(f"Model {model_name!r} is not configured. /m lists the models there are; "
                        "/custom add <name> <endpoint> [model_id] adds one.")

    endpoint = cm["endpoint"].rstrip("/")
    # The endpoint should be the base URL (e.g. https://host.example.com/v1).
    # We append /chat/completions if not already there
    if endpoint.endswith("/chat/completions"):
        url = endpoint
    elif endpoint.endswith("/v1") or endpoint.endswith("/openai"):
        # "/openai": a provider's OpenAI-compatible base under its own versioned path, e.g.
        # Google's https://generativelanguage.googleapis.com/v1beta/openai.
        url = f"{endpoint}/chat/completions"
    else:
        url = f"{endpoint}/v1/chat/completions"

    # Resolve the Authorization header by backend/transport.
    endpoint_host = endpoint.replace("https://", "").replace("http://", "").split("/")[0]
    backend = cm.get("backend") or cm.get("api_format", "openai")
    # is_local: ollama / LM Studio / vLLM running on the local box — no auth needed.
    _host_only = endpoint_host.split(":")[0]
    is_local = backend in ("ollama", "local") or _host_only in ("localhost", "127.0.0.1", "0.0.0.0", "::1")
    # malgra: secure inference proxy (RSA->AES-GCM channel + JWT or API-key bearer).
    is_malgra = backend == "malgra"

    _malgra_bearer = ""
    _malgra_mod = None
    if is_malgra:
        from wolfgang.plugins import malgra as _malgra_mod
        # malgra serves /chat/completions at its base (no implicit /v1).
        if not endpoint.endswith("/chat/completions"):
            url = f"{endpoint}/chat/completions"
        # Bearer precedence: api_key (hosted gateway: the caller's key; the jwt_* key material
        # then only signs X-Malgra-Attestation) > minted identity JWT (XAA, else HS256/RS256).
        _malgra_bearer = _malgra_mod.resolve_bearer(cm)
        auth_header = f"Bearer {_malgra_bearer}" if _malgra_bearer else None
    elif is_local:
        # Local OpenAI-compatible servers (Ollama, LM Studio, vLLM) ignore auth or
        # accept any bearer. Use the configured api_key if present, else a placeholder.
        auth_header = f'Bearer {cm.get("api_key") or "local"}'
    else:
        # A provider plugin may supply an auth header for its hosted endpoints (e.g.
        # a token exchange); otherwise fall back to a configured api_key as a Bearer.
        auth_header = app.harness_request_auth_header(cm, backend, endpoint, endpoint_host)
        if not auth_header and cm.get("api_key"):
            auth_header = f'Bearer {cm["api_key"]}'
        if not auth_header:
            raise Exception("Could not get auth for this endpoint (set an api_key, or install the provider plugin)")

    # Convert messages to OpenAI format (standard messages array)
    api_messages = []

    # Auto-load skills into the system prompt: the mandatory ones, plus those whose triggers match
    # the conversation's first user message or its latest one (so a skill asked for later in a
    # conversation loads too, and one asked for at the start stays loaded).
    required_skill_blobs: list[str] = []
    try:
        def _text_of(m) -> str:
            c = m.get("content")
            if isinstance(c, list):
                return "\n".join(str(b.get("text") or "") for b in c
                                 if isinstance(b, dict) and b.get("type") == "text").strip()
            return str(c or "").strip()
        user_texts = [t for t in (_text_of(m) for m in messages if m.get("role") == "user") if t]
        if user_texts:
            first_text, last_text = user_texts[0], user_texts[-1]
            match_text = first_text if first_text == last_text else f"{first_text}\n{last_text}"
            for sdef in app._select_required_skills(match_text):
                body = app._skill_reminder_body(sdef, last_text)
                if body:
                    required_skill_blobs.append(body)
    except Exception:
        required_skill_blobs = []

    sys_text = (system_prompt or "").strip()
    if required_skill_blobs:
        sys_text = (sys_text + "\n\n" if sys_text else "") + "\n\n".join(required_skill_blobs)

    if sys_text:
        api_messages.append({"role": "system", "content": sys_text})

    for msg in messages:
        role = msg["role"]
        content = msg["content"]

        if isinstance(content, list):
            # Convert content_list blocks to OpenAI format
            text_parts = []
            image_parts = []
            tool_calls_out = []
            tool_results_out = []

            for block in content:
                btype = block.get("type")
                if btype == "text" and block.get("text"):
                    text_parts.append(block["text"])
                elif btype == "image":
                    img = app._image_block_as("openai", block)
                    if img:
                        image_parts.append(img)
                elif btype == "tool_use":
                    tool_calls_out.append({
                        "id": block.get("id", ""),
                        "type": "function",
                        "function": {
                            "name": block.get("name", ""),
                            "arguments": json.dumps(block.get("input", {})),
                        },
                    })
                elif btype == "tool_result":
                    tool_results_out.append({
                        "role": "tool",
                        "tool_call_id": block.get("tool_use_id", ""),
                        "content": str(block.get("content", "")),
                    })

            if role == "assistant":
                msg_out = {"role": "assistant"}
                if text_parts:
                    msg_out["content"] = "\n".join(text_parts)
                else:
                    msg_out["content"] = None
                if tool_calls_out:
                    msg_out["tool_calls"] = tool_calls_out
                api_messages.append(msg_out)
            elif role == "user" and tool_results_out:
                # Tool results are individual messages in OpenAI format
                api_messages.extend(tool_results_out)
            elif image_parts:
                # Multimodal: content is a list of text + image_url parts
                parts = ([{"type": "text", "text": "\n".join(text_parts)}] if text_parts else []) + image_parts
                api_messages.append({"role": role, "content": parts})
            elif text_parts:
                api_messages.append({"role": role, "content": "\n".join(text_parts)})
        else:
            if content:
                api_messages.append({"role": role, "content": content})

    # Build OpenAI-format tool schema, including MCP + smcp tools (so local /
    # OpenAI-compatible models can call them).
    tools = app.build_openai_schema(app.REGISTRY, tool_gate=app.make_tool_gate())
    tools += app._generic_specs_as_openai(app._get_mcp_tool_specs() + app._get_smcp_tool_specs())

    # Use model_id from config if specified, otherwise use the registry name
    model_id = cm.get("model_id", model_name.upper())

    # Tool-calling support by transport (local/OpenAI/Anthropic on; some hosted
    # backends opt-in or off, per the plugin's capability rules).
    supports_tools = app.custom_model_supports_tools(model_name)

    # Always stream. Per-model overrides honored when present, else defaults.
    def _num(v, default):
        try:
            return type(default)(v)
        except (TypeError, ValueError):
            return default
    payload = {
        "model": model_id,
        "messages": api_messages,
        "max_tokens": _num(cm.get("max_tokens"), 8192) if cm.get("max_tokens") is not None else 8192,
        "temperature": _num(cm.get("temperature"), 0.7) if cm.get("temperature") is not None else 0.7,
        "stream": True,
    }
    _apply_reasoning(payload, cm)
    for opt in ("top_p",):
        if cm.get(opt) is not None:
            payload[opt] = _num(cm.get(opt), 1.0)
    if supports_tools and tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    headers = {"Content-Type": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header
    # Optional per-model extra headers (e.g. OpenRouter attribution). setdefault
    # only: a config entry can never clobber Authorization/Content-Type (or the
    # attestation header, which is set unconditionally below).
    for _k, _v in (cm.get("extra_headers") or {}).items():
        headers.setdefault(str(_k), str(_v))

    # Per-request attestation: sign this exact payload (hash-bound, single-use) so malgra can
    # verify the client-side chain. This turn's content-guard evidence (memory-recall verdicts +
    # per-item spans) rides in the claims. "" (no key / no pyjwt) simply sends no header.
    _attestation = ""
    if is_malgra:
        _checks = _spans = _mcp = None
        try:
            from wolfgang.plugins import content_guard as _cg
            _checks, _spans, _mcp = _cg.consume_turn_evidence()
            # Per-message provenance spans (user=trusted, tool_result=untrusted, …) merged
            # with any memory-recall spans, so malgra can treat untrusted context as data-only.
            _prov = _cg.provenance_spans(payload.get("messages", []))
            _spans = (_spans or []) + _prov if _prov else _spans
        except Exception:
            pass
        # Sandbox posture (podman launcher marker + voucher) rides in the env claim so
        # malgra's [policy.sandbox] can verify/require it. Empty dict when unsandboxed.
        _sandbox = None
        try:
            _sandbox = (app.harness_sandbox_evidence() or {}).get("sandbox")
        except Exception:
            pass
        _attestation = _malgra_mod.sign_attestation(cm, payload, checks=_checks, spans=_spans,
                                                    mcp=_mcp, sandbox=_sandbox)
        if _attestation:
            # OAA specs/00 §2.1: under its OAA- name and its earlier name, same value
            from wolfgang.core import oaa_headers as _hdr
            headers.update(_hdr.both("Attestation", _attestation))

    # malgra encrypted channel: seal the request and decrypt the response,
    # feeding the same SSE consumer (live streaming preserved).
    if is_malgra and cm.get("secure"):
        return _malgra_mod.request(
            endpoint, url, payload, _malgra_bearer, cm.get("handshake_secret"),
            stream_callback=stream_callback, cancel_flag=cancel_flag, render_queue=render_queue,
            stream_consumer=app._consume_openai_stream, parse_unary=app.parse_openai_response,
            pubkey_sha256=cm.get("malgra_pubkey_sha256"),
            instance_pubkey=cm.get("malgra_instance_pubkey"),
            attestation=_attestation or None,
            channel_min=int(cm.get("malgra_channel_min") or 2),       # 2 unless set: no version 1 handshake; 3 = HPKE only
            accept_hosted=cm.get("accept_guard_hosted") is True,
            require_receipt=_malgra_mod.requires_receipt(cm),     # no verified receipt: the answer is refused
            audit_passes=_malgra_mod.audit_passes_for(cm),
            policy_of=_malgra_mod.policy_of(cm),          # receipts name the policy the statement names
        )

    # Plaintext malgra (the normal hosted case: HTTPS through a reverse proxy) — read the
    # gateway's governance headers (PII/route/receipt/sandbox/profile/tenant) as soon as
    # the response starts, exactly as the encrypted channel does.
    _on_response = _malgra_mod.response_recorder(cm, request=payload) if is_malgra else None

    return app._call_openai_streaming(url, payload, headers, stream_callback,
                                      cancel_flag=cancel_flag, render_queue=render_queue,
                                      on_response=_on_response)


def _call_openai_streaming(url, payload, headers, stream_callback=None, cancel_flag=None, render_queue=None,
                           on_response=None):
    """Handle OpenAI-compatible streaming response (SSE with data: lines).

    `on_response(response)`, when given, is called once the 200 response has started (headers
    available, body not yet consumed) — the hook a gateway transport uses to read its
    response headers on a streaming reply."""
    response = app.requests.post(url, json=payload, headers=headers, stream=True, timeout=120)
    if response.status_code != 200:
        msg = f"Custom model API error {response.status_code}: {response.text[:300]}"
        # a gateway's refusal carries a receipt: the transport checks and keeps it (malgra)
        refusal = getattr(on_response, "refusal", None)
        problem = refusal(response) if refusal is not None else None
        if problem:
            msg += f" [receipt problem: {problem}; malgra_require_receipt = true]"
        from wolfgang.core.context import is_context_length_error, ContextLengthError
        if response.status_code in (400, 413) and is_context_length_error(msg):
            raise ContextLengthError(msg)
        raise Exception(msg)
    if on_response is not None:
        on_response(response)
    lines = (l.decode("utf-8") if isinstance(l, bytes) else l for l in response.iter_lines())
    return app._consume_openai_stream(lines, stream_callback=stream_callback,
                                      cancel_flag=cancel_flag, render_queue=render_queue)


def _consume_openai_stream(line_iter, stream_callback=None, cancel_flag=None, render_queue=None):
    """Accumulate an OpenAI-compatible SSE line stream (already decoded strings)
    into {content, usage, stop_reason}. Shared by the plaintext and the malgra
    encrypted transports."""
    current_text = ""
    tool_calls_acc = {}  # index -> {id, name, arguments}
    last_update = 0

    def _emit_text():
        nonlocal last_update
        if not current_text:
            return
        now = time.monotonic()
        if now - last_update > 0.05:
            if render_queue:
                render_queue.put(("text", current_text))
            elif stream_callback:
                stream_callback(current_text)
            last_update = now

    try:
        for line in line_iter:
            if cancel_flag and cancel_flag[0]:
                break
            if not line:
                continue
            line_str = line.decode("utf-8") if isinstance(line, bytes) else line
            if not line_str.startswith("data:"):
                continue
            data_str = line_str[5:].strip()
            if not data_str or data_str == "[DONE]":
                continue
            try:
                data = json.loads(data_str)
            except json.JSONDecodeError:
                continue

            choices = data.get("choices", [])
            if not choices:
                continue
            delta = choices[0].get("delta", {})

            text_chunk = delta.get("content") or ""
            if text_chunk:
                current_text += text_chunk
                _emit_text()

            for tc_delta in delta.get("tool_calls", []):
                idx = tc_delta.get("index", 0)
                if idx not in tool_calls_acc:
                    tool_calls_acc[idx] = {"id": "", "name": "", "arguments": ""}
                tc = tool_calls_acc[idx]
                if tc_delta.get("id"):
                    tc["id"] = tc_delta["id"]
                fn = tc_delta.get("function", {})
                if fn.get("name"):
                    old_name = tc["name"]
                    tc["name"] += fn["name"]
                    if not old_name and tc["name"] and render_queue:
                        render_queue.put(("tool", tc["name"]))
                if fn.get("arguments"):
                    tc["arguments"] += fn["arguments"]
    finally:
        # Flush final text
        if current_text:
            if render_queue:
                render_queue.put(("text", current_text))
            elif stream_callback:
                stream_callback(current_text)
        if render_queue:
            render_queue.put(("done", None))

    content_blocks = []
    if current_text:
        content_blocks.append({"type": "text", "text": current_text})
    for tc in tool_calls_acc.values():
        try:
            input_data = json.loads(tc["arguments"] or "{}")
        except json.JSONDecodeError:
            input_data = {}
        content_blocks.append({
            "type": "tool_use",
            "id": tc["id"] or f"call_{len(content_blocks)}",
            "name": tc["name"],
            "input": input_data,
        })

    stop_reason = "tool_use" if tool_calls_acc else "end_turn"
    return {"content": content_blocks, "usage": {}, "stop_reason": stop_reason}


def parse_openai_response(data):
    """Parse an OpenAI-compatible chat completions response into our internal format"""
    content_blocks = []

    choices = data.get("choices", [])
    if not choices:
        return {"content": [], "usage": data.get("usage", {}), "stop_reason": "end_turn"}

    message = choices[0].get("message", {})
    finish_reason = choices[0].get("finish_reason", "stop")

    # Text content
    if message.get("content"):
        content_blocks.append({"type": "text", "text": message["content"]})

    # Tool calls
    tool_calls = message.get("tool_calls", [])
    for tc in tool_calls:
        func = tc.get("function", {})
        try:
            input_data = json.loads(func.get("arguments", "{}"))
        except json.JSONDecodeError:
            input_data = {}

        content_blocks.append({
            "type": "tool_use",
            "id": tc.get("id", f"call_{len(content_blocks)}"),
            "name": func.get("name", ""),
            "input": input_data,
        })

    usage = data.get("usage", {})
    # Normalize usage field names (OpenAI uses prompt_tokens/completion_tokens)
    normalized_usage = {
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "completion_tokens": usage.get("completion_tokens", 0),
    }

    stop_reason = "tool_use" if tool_calls else "end_turn"
    return {
        "content": content_blocks,
        "usage": normalized_usage,
        "stop_reason": stop_reason,
    }
