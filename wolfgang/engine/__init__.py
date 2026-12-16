"""wolfgang engine package.

Modular pieces extracted from the app.py monolith (strangler-fig migration):
tool registry/dispatch, tool-schema builders, model providers, the agent loop.
app.py imports from here and keeps thin re-export shims so the TUI (which talks
to app) keeps working unchanged.
"""
