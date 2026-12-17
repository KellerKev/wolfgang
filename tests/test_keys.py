"""The terminal UI's keys and the [keys] table that changes them."""
from wolfgang.ui import keys as K


def test_defaults_avoid_the_keys_editor_terminals_keep():
    keys, warnings = K.resolve_keys(None)
    assert warnings == []
    assert keys["mode"].split(",")[0] == "shift+tab"
    for kid, value in keys.items():
        first = value.split(",")[0]
        assert first not in K.EDITOR_TAKEN, kid


def test_keys_table_overrides_normalizes_and_reports():
    keys, warnings = K.resolve_keys({
        "mode": "F2", "model": "Ctrl + T, f3", "copy": "", "paste_image": "none",
        "quit": "ctl+d", "nope": "x", "clear": ["alt+l", "ctrl+l"],
    })
    assert keys["mode"] == "f2"
    assert keys["model"] == "ctrl+t,f3"
    assert keys["copy"] == "" and keys["paste_image"] == ""
    assert keys["quit"] == "ctrl+d"          # the typo keeps the default
    assert keys["clear"] == "alt+l,ctrl+l"
    assert any("nope" in w for w in warnings)
    assert any("ctl+d" in w for w in warnings)


def test_same_key_twice_is_reported():
    _keys, warnings = K.resolve_keys({"mode": "f2", "model": "f2"})
    assert any("f2 is set for both mode and model" in w for w in warnings)


def test_normalize_and_label():
    assert K.normalize_key("Shift+Ctrl+X") == "ctrl+shift+x"
    assert K.normalize_key("ctrl+`") == "ctrl+grave_accent"
    assert K.normalize_key("ctrl++") == "ctrl+plus"
    assert K.normalize_key("hyper+") is None
    assert K.normalize_key("ctrl+ctrl+t") is None
    assert K.label("shift+tab") == "Shift+Tab"
    assert K.label("ctrl+alt+c") == "Ctrl+Alt+C"
    assert K.label("f12") == "F12"
    assert K.label("ctrl+grave_accent") == "Ctrl+`"
    assert K.label("") == "no key"


def test_editor_warning_only_in_an_editor_terminal(monkeypatch):
    keys, _ = K.resolve_keys({"mode": "ctrl+p"})
    monkeypatch.delenv("TERM_PROGRAM", raising=False)
    assert K.editor_taken_warnings(keys) == []
    monkeypatch.setenv("TERM_PROGRAM", "vscode")
    assert any("Ctrl+P is kept by this editor" in w for w in K.editor_taken_warnings(keys))
    # A second key that does reach Wolfgang is fine.
    keys, _ = K.resolve_keys({"mode": "ctrl+p,f2"})
    assert K.editor_taken_warnings(keys) == []
