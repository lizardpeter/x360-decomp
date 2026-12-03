# Original STFS device ABI recovery

The prior storage census proves three calls to StfsCreateDevice with r4=88 and r3 pointing to a local stack request, not the SDK's guessed three-argument signature. All three test signed r3 status. The original success path reads at least request offset +72, and two call sites also read +76. Fourteen StfsControlDevice sites use commands 0 through 5, with command 3 and 4 pointing to local buffers. A bounded original-image control-flow and conservative register/stack provenance pass now identifies concrete writes, loads, request-pointer escapes and success/failure paths for the exact original owners. Unknown instructions and merged conflicting register facts remain unresolved. This evidence is not an implemented kernel driver or a claim that a profile has been signed in.

## Native provenance confirmation

Run 46030200178 passed. All three original STFS create sites have a proven 88-byte stack request. The +72 output word is read on all three successful paths; +76 is read on two. Both +0 and +28 receive pointers through original calls; +28 is a 36-byte input copy. The two 64-bit fields at +8/+16, 32-bit fields +24/+64/+68, and byte flags +80..83 remain typed only by observed access width until their semantics are proved. This avoids guessing a file handle or producing an invented device pointer.

### Correct native error contract for the proven request ABI
The pinned SDK was declaring StfsCreateDevice as three unrelated arguments and returning success without setting either original output. StfsControlDevice likewise returned success for every command. The corrected host ABI accepts the independently proven 88-byte request (validates read/write spans), reports NOT_SUPPORTED until the real guest-device ownership/lifecycle is reconstructed, and leaves all request fields unchanged. Commands 0 through 5 return an honest unsupported status without touching an unknown device object. Native tests exercise valid and invalid requests, all six commands and output preservation. This prevents fabricated success and uninitialized device references, but does not mount or authenticate a profile.

### Original storage notification registration

The original XAM registration at 8167EE34 constructs callback address 8167B700 in r3; its return is ignored. The verified-entry builder checks the exact instructions, imported ordinal 020E and a bounded leaf extent before requesting AOT generation. The native runtime stores only a mapped callback in per-title state, rejects unmapped addresses and clears it on detach. The native test exercises registration, rejection, removal and reset. Content-device callbacks require a notification producer.

### Retail kernel notification results

The recovered 17559 kernel resolves ordinal 020E to `8012BAF8`. It replaces the callback with an atomic store and returns zero at `8012BB18`. Ordinal 0210 resolves to `8012BD48`. It checks the list head at `8012BD80` and returns `8000001A` (STATUS_NO_MORE_ENTRIES) without touching the caller's pointer when empty. For a queued record it first unlinks the entry, copies 24 bytes, clears the first eight bytes of the output, and returns zero. A producer at `8012BCA8` queues the record and calls the registered callback after releasing the lock.

The hosted runtime now returns the verified statuses for registration and an empty queue. It still validates callback addresses and keeps registration scoped to the attached title. The existing filesystem mount does not publish a content-device record. This change supplies the correct empty-queue behavior and preserves the distinction between a mounted directory and a device recognized by XAM.

### Retail kernel boundary reached during local profile creation

[Integrated run 47155338594](https://github.com/lizardpeter/x360-decomp/actions/runs/47155338594) reached the original Create Profile app and keyboard, submitted the default name, and left a nonempty file. The strict storage preflight saw one candidate and parsed none. The original XAM call at `816871B8` hit the hosted `StfsCreateDevice` implementation, which does not implement device creation. A nonempty file is not a saved profile, and no local sign-in was observed.

The hash-verified retail 17559 kernel resolves ordinal `0259` to `800B04C8`. It rejects an incorrect request length or an unsigned byte at request offset `+80` below 5 before using the backing file handle at `+24`. It queries volume class 3 and file class 17 at `800B0510` and `800B0548`, then creates an event and a device. On success it writes the device object at `800B0848` (request `+72`) and an address into its device extension at `800B0854` (request `+76`). Ordinal `025A` starts at `800B02B8` and reads the extension at device offset `+24` before control dispatch. These are real device-lifetime outputs; a read-only host parser cannot substitute for them.

The hosted path now preserves the retail selector rejection and the profile trace records exact STFS return statuses, without logging request contents or account identifiers. Requests that pass the size and selector checks still return NOT_SUPPORTED. End-to-end success requires a valid package after shutdown, successful re-enumeration by original XAM on relaunch, and a real local signed-in state.
