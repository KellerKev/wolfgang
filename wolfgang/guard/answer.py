"""Private answers: the customer's own model answers, and the guard signs input AND output.

OpenAI shape (/v1/chat/completions) is forwarded as is, with the model set to the configured
answer model; to an upstream that speaks the Anthropic API only text turns are translated, and a
turn with tools, tool results or images is refused rather than answered without them. Anthropic shape (/v1/messages) is translated to the upstream's OpenAI shape and back.
The returned token binds `prompt_sha256` (the request body the guard received) and
`output_sha256` (the response body it returns), plus the model that answered, so Malgra can prove
a private request ran on the customer's model and its answer was not changed on the way.
Streaming is refused for now: a signature over a stream needs the assembled output.
"""
from __future__ import annotations

import time
import uuid

from . import CHECK_NAME, HEALTH_TYP, VERSION, sign, upstream
from .config import GuardConfig


class AnswerError(RuntimeError):
    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


def _sign(cfg, private_pem, request: dict, response: dict, model: str) -> str:
    return sign.sign(private_pem, cfg.guard_id, cfg.audience, {
        "prompt_sha256": sign.sha256_of(request),
        "output_sha256": sign.sha256_of(response),
        "model": model,
        "checks": [{"name": CHECK_NAME, "version": VERSION, "verdict": "allow", "score": 0.0,
                    "labels": {"private_answer": True}}],
    })


def openai(cfg: GuardConfig, private_pem: bytes, body: dict) -> tuple[dict, str]:
    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        raise AnswerError("send an OpenAI chat body with messages", 400)
    if body.get("stream"):
        raise AnswerError("streaming is not supported on the signed answer path yet", 400)
    if cfg.upstream.api == "anthropic":
        # The upstream speaks the Anthropic API, and only text turns are translated to it: a turn
        # with tools, tool calls, tool results or images would lose them and be answered as a
        # different question. Refused, never dropped (OAA specs/11 §3).
        why = upstream.untranslatable(body)
        if why:
            raise AnswerError(f"this guard's model takes text turns only: {why}", 400)
    up_body = dict(body)
    up_body["model"] = cfg.upstream.answer_model
    up_body["stream"] = False
    try:
        resp = upstream.chat(cfg.upstream, up_body)
    except upstream.UpstreamError as exc:
        raise AnswerError(str(exc), exc.status) from exc
    model = str(resp.get("model") or cfg.upstream.answer_model)
    return resp, _sign(cfg, private_pem, body, resp, model)


def _anthropic_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def anthropic(cfg: GuardConfig, private_pem: bytes, body: dict) -> tuple[dict, str]:
    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        raise AnswerError("send an Anthropic messages body", 400)
    if body.get("stream"):
        raise AnswerError("streaming is not supported on the signed answer path yet", 400)
    # Only text turns are translated here. A turn with tools, tool calls, tool results or images
    # would lose them and be answered as a different question; send it to /v1/chat/completions
    # in the chat shape (a gateway converts it, OAA specs/11 §3).
    if body.get("tools") or any(
            isinstance(m, dict) and isinstance(m.get("content"), list)
            and any(isinstance(p, dict) and p.get("type") not in ("text", None) for p in m["content"])
            for m in body["messages"]):
        raise AnswerError("this route answers text turns only; send a turn with tools or images to "
                          "/v1/chat/completions in the chat shape", 400)
    msgs = []
    system = _anthropic_text(body.get("system"))
    if system:
        msgs.append({"role": "system", "content": system})
    for m in body["messages"]:
        if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
            msgs.append({"role": m["role"], "content": _anthropic_text(m.get("content"))})
    up_body = {"model": cfg.upstream.answer_model, "messages": msgs, "stream": False}
    if body.get("max_tokens"):
        up_body["max_tokens"] = int(body["max_tokens"])
    if body.get("temperature") is not None:
        up_body["temperature"] = body["temperature"]
    try:
        resp = upstream.chat(cfg.upstream, up_body)
    except upstream.UpstreamError as exc:
        raise AnswerError(str(exc), exc.status) from exc
    text = upstream.text_of(resp)
    finish = (resp.get("choices") or [{}])[0].get("finish_reason")
    usage = resp.get("usage") or {}
    model = str(resp.get("model") or cfg.upstream.answer_model)
    out = {
        "id": "msg_" + uuid.uuid4().hex[:24],
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "max_tokens" if finish == "length" else "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": int(usage.get("prompt_tokens") or 0),
                  "output_tokens": int(usage.get("completion_tokens") or 0)},
    }
    return out, _sign(cfg, private_pem, body, out, model)


def health(cfg: GuardConfig, private_pem: bytes) -> dict:
    """A signed health answer: the platform tests the link and the registered key end to end with it.

    It is not shaped like a verdict and cannot be used as one (OAA specs/11 §7: a health check carries
    no verdict and no answer): its token is typed `oaa-guard-health+jwt`, carries no `checks` (so no
    `customer.guard` check a gateway would read a verdict from) and no answering `model`, and its
    `prompt_sha256` binds only the probe below, never a request."""
    probe = {"health": cfg.guard_id}
    token = sign.sign(private_pem, cfg.guard_id, cfg.audience, {
        "prompt_sha256": sign.sha256_of(probe),
        "health": {"evaluate_model": cfg.upstream.evaluate_model,
                   "answer_model": cfg.upstream.answer_model, "version": VERSION},
    }, typ=HEALTH_TYP)
    return {"status": "ok", "guard_id": cfg.guard_id, "version": VERSION, "time": int(time.time()),
            "models": {"evaluate": cfg.upstream.evaluate_model, "answer": cfg.upstream.answer_model},
            "probe": probe, "attestation": token}
