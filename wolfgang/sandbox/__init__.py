"""Host-side podman sandbox launcher for wolfgang.

Runs OUTSIDE the agent's trust boundary: it never imports ``app`` (importing
app triggers plugin discovery, config load, and onboarding). Usage:

    wolfgang sandbox run [PROFILE] [--project PATH] [-- ...wolfgang args]
    wolfgang sandbox init            # interactive wizard
    wolfgang sandbox build           # build the container image
    wolfgang sandbox list | show P
"""
