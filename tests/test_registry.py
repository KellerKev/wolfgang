"""ToolRegistry adoption — must mirror the legacy TOOLS dict."""


def test_registry_matches_tools_dict(app_mod):
    reg_names = [s.name for s in app_mod.REGISTRY.list_specs()]
    # Same names, same order as the source TOOLS dict.
    assert reg_names == list(app_mod.TOOLS.keys())


def test_registry_specs_carry_description_and_params(app_mod):
    for spec in app_mod.REGISTRY.list_specs():
        desc, params, fn = app_mod.TOOLS[spec.name]
        assert spec.description == desc
        assert spec.input_schema == params
        assert app_mod.REGISTRY.handler(spec.name) is fn


def test_dispatch_goes_through_registry(app_mod):
    # Unknown tool resolves via REGISTRY.has now.
    assert app_mod.run_tool("nope_not_real", {}).startswith("error")
    assert app_mod.REGISTRY.has("read")
