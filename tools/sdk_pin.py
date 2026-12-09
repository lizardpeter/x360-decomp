#!/usr/bin/env python3
"""The ReXGlue SDK every build uses.

The x360-metro branch of lizardpeter/rexglue-sdk is upstream ReXGlue at
UPSTREAM_BASE plus the Metro fixes, one commit each. Change the SDK there and
move REVISION here; do not patch SDK source from this repository.
"""
REPOSITORY = "lizardpeter/rexglue-sdk"
BRANCH = "x360-metro"
REVISION = "fe88a2cb4a410130afc137f2c64015c087301628"
UPSTREAM = "rexglue/rexglue-sdk"
UPSTREAM_BASE = "a3e1d82678ca20d68d4837a8e9ee4652ff073745"
