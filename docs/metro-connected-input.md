# Connected input regression

The live original XAM callback accepted hosted device 0 as guest port 0 in run 45941015478. The earlier test covered unmapped callbacks and rejection only. This follow-up exercises the actual SDK input system, actual guest-thread export dispatcher, and a controlled test driver with two ports. It checks callback ABI, port assignment, idempotent enumeration, distinct button/axis values, packet counters, capability encoding, invalid context and overlap rejection, and unplugged read failures. The controlled driver exists only in tests; production remains host-provider-backed. Unplug notification/rebinding and full original dashboard navigation remain unverified. This branch adds test infrastructure only and does not cancel a graphical build.

The regression is now included in the main integrated input suite, not a separate patch workflow.


## Keystroke repeat and disconnect lifecycle

The native pad keystroke synthesizer previously emitted a timed repeat before inspecting changed button state. A delayed poll could emit another key-down after release, or indefinitely starve new button transitions if repeat was due every time it was polled. It also compared a wrapping guest uptime using absolute addition. The corrected path reports changes first, repeats only a still-held key, uses unsigned elapsed time, and does not cancel the current repeat on an unrelated release. Per-user disconnect clears the synthesizer and physical activity baseline. Input-system shutdown clears stale device tracking, consumed buttons and input state while retaining packet serial continuity. An absent user no longer receives a fabricated zero text-activity success. Deterministic synthesizer tests cover simultaneous/overdue transitions, unrelated releases and a 32-bit clock wrap; a real hosted fake-provider regression covers disconnect/reconnect and absence. No original XAM binding or Guide event ABI is changed. Live dashboard validation remains separate.
