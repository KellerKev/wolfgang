"""Multimodal image support — neutral block conversion + the openai-compat image path."""
import base64

import pytest


def test_image_block_as_per_provider(app_mod):
    blk = {"type": "image", "source": {"media_type": "image/jpeg", "data": "QUJD"}}
    assert app_mod._image_block_as("openai", blk) == {
        "type": "image_url", "image_url": {"url": "data:image/jpeg;base64,QUJD"}}
    # The provider-specific image shape lives in its provider plugin now.
    assert app_mod._image_block_as("anthropic", blk) == {
        "type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "QUJD"}}
    assert app_mod._image_block_as("openai", {"source": {}}) is None  # no data


def test_image_file_to_block_sniffs_media_type(app_mod, tmp_path):
    png = tmp_path / "x.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 32)
    blk = app_mod.image_file_to_block(str(png))
    assert blk["type"] == "image" and blk["source"]["media_type"] == "image/png"
    assert base64.b64decode(blk["source"]["data"]).startswith(b"\x89PNG")

    jpg = tmp_path / "y.JPG"
    jpg.write_bytes(b"\xff\xd8\xff" + b"0" * 16)
    assert app_mod.image_file_to_block(str(jpg))["source"]["media_type"] == "image/jpeg"

    assert app_mod.image_file_to_block(str(tmp_path / "nope.png")) is None


def test_read_clipboard_image_none_off_darwin(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod.sys, "platform", "linux")
    assert app_mod.read_clipboard_image() is None


def test_openai_compatible_sends_image_url(app_mod, monkeypatch):
    """An image content block reaches the OpenAI payload as a multimodal image_url part."""
    app_mod._wolfgang_config = {
        "default_model": "vis",
        "custom_models": [{"name": "vis", "endpoint": "http://localhost:8092/v1",
                           "backend": "openai", "model_id": "qwen-vl"}],
    }
    monkeypatch.setattr(app_mod, "MODEL", "vis", raising=False)
    captured = {}

    def fake_stream(url, payload, headers, *a, **k):
        captured.update(payload)
        return {"content": [{"type": "text", "text": "a cat"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    msgs = [{"role": "user", "content": [
        {"type": "image", "source": {"media_type": "image/png", "data": "QUJD"}},
        {"type": "text", "text": "what is this?"},
    ]}]
    app_mod.call_openai_compatible(msgs, "sys")
    user = next(m for m in captured["messages"] if m["role"] == "user")
    assert isinstance(user["content"], list)
    kinds = [p.get("type") for p in user["content"]]
    assert "image_url" in kinds and "text" in kinds
    img = next(p for p in user["content"] if p["type"] == "image_url")
    assert img["image_url"]["url"] == "data:image/png;base64,QUJD"
