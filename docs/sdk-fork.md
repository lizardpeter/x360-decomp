# ReXGlue SDK fork

Every build uses [lizardpeter/rexglue-sdk](https://github.com/lizardpeter/rexglue-sdk), branch `x360-metro`, at the commit pinned in `tools/sdk_pin.py`. The branch is upstream ReXGlue `a3e1d826` plus the Metro fixes, one commit each.

Until December 2026 this repository rewrote SDK source at build time with `tools/patch_*.py` scripts and appended `tests/sdk/*.cpp` into SDK test files. Those scripts and tests now live in the fork as ordinary commits, in the same order the production build applied them, so the source the workflows build is unchanged. The experimental transactional module-lifetime change, which was never in the production stack, is on its own branch, `x360-module-lifetime`.

## Rules

- Fix SDK bugs in the fork, at the root cause, with a test in the SDK's own suite. Do not add source-rewriting scripts here.
- After changing the fork, update `REVISION` in `tools/sdk_pin.py` and the `ref:` and cache keys in the workflows. `tests/test_sdk_pin.py` fails if any of them disagree.
- Send general fixes (code generation, Vulkan, loader defects) upstream where possible, and rebase the branch when upstream moves.
- `tools/verify_sdk_fork.py` checks that a checkout is the pinned commit and that its XAM routing tables (521 dashboard imports, 233 HUD imports, the five profile UI modules) still match the original images. Every SDK-building workflow runs it.

The original-image inventories that the patch scripts used to carry are now in `tools/metro_bindings.py` and `tools/pirs_public_key.py`.
