# Kernel-first retail 17559 reconstruction

The retail kernel, rather than the compatibility runtime, is the desired authority for kernel behavior. Keep existing dashboard/XAM AOT and host adapters as a separate integration baseline. Do not treat imports or compatibility implementations as faithful kernel functions.

## Current evidence

Source audit 46210937071, job 141184263488, artifact 15290150354, passed. Exact CE and CF/CG source hashes and signed PIRS authentication are documented in [originals.md](originals.md). The CE identity is hash-pinned but independently authenticated CE and decoded 17559 kernel are still absent. No delta compatibility or driver behavior has been established.

The independent public research notes at https://github.com/InvoxiPlayGames/x360-research/blob/master/official-software/kernel/memory_map.md identify retail 17559 kernel virtual address 80040000. This is a reference hypothesis for candidate intake, not proof of our own image. The separate https://github.com/AleBello7276/xkrnl-decomp project explicitly targets 17489 development xboxkrnld.exe; it is a reference only and cannot seed retail 17559 addresses or authenticate retail bytes.

## Gates

1. Obtain an authorized already-decoded 17559 image, with independently recorded provenance and digest. Keep source bytes local and ignored. The current CE and update records are source candidates, not that image.
2. Run structural candidate intake. The new tool requires an already loaded PE image, a supplied SHA-256 and bounded section, entry and exception-directory layout. It inventories the standard little-endian PE export directory if present and compares kinds to the 519 existing XAM/dashboard import ordinals. A different format must be investigated, not force-parsed. Matching ordinals are not proof of build identity. No kernel candidate is automatically promoted to the existing Ghidra verified-image pipeline.
3. Establish exact retail identity and address mapping independently. Then adapt the existing Xenon Ghidra seed/export pipeline to the observed kernel format and record real original function boundaries, exports and global symbols.
4. Separate portable kernel code from hardware-specific driver, hypervisor and machine services; replace compatibility providers only after original-behavior evidence and differential tests.
5. Run integrated XAM, dashboard and boot animation on the recovered contracts. Require guest-presented frames, input, Guide and actual profile operations. DeviceAuth remains an explicit unsupported provider until its legitimate implementation is established.

Example local structural intake, after obtaining the decoded image:

```sh
python tools/audit_kernel_candidate.py /path/to/loaded-kernel.image.bin --sha256 EXPECTED_SHA256 --receipt build/kernel-candidate.json
```

The parser's PE layout and export interpretation are tested using synthetic fixtures only. The actual retail kernel format and image are not yet verified; raw disk-format PE, protected firmware fragments and other layouts are intentionally rejected. Keep full original code and binaries outside Git.

## Original update recovery experiment

The separately licensed GPL-2.0 utility [xenon-bltool](https://github.com/InvoxiPlayGames/xenon-bltool) at e780331d0a561405f756f75be81c66f1b6a12fa5 explicitly supports CE decompression and original CF/CG updates. Its source is checked out separately, not copied into this project. Direct R2 inspection finds 36 bounded CE compression blocks covering exactly 352362 input bytes and 1179648 decompressed bytes. The recovery experiment validates the signed update container, reference CF signature, reference base/target integrity checks, and then tries the loaded PE candidate inventory. It rejects mismatched inputs rather than modifying any checks. The assumed HV split at 0x40000 and version export interpretation require actual output validation.

Run locally using a checkout of the pinned reference:
```sh
make -C build/reference/xenon-bltool
python tools/fetch_originals.py --only kernel_base_ce1888 --only pirs
python tools/recover_kernel_image.py --reference build/reference/xenon-bltool --output build/kernel-recovery
```

CI uploads only JSON metadata; the raw recovered firmware is never distributed or executed. Upstream tool output is captured and not printed because it includes sensitive intermediate values. A successful delta recovery and a successful structural inventory are separate gates; the receipt preserves the former even if PE parsing fails. No result is claimed before the run finishes.

## Successful recovery: 46211521261

The recovery job 141186099844 passed, metadata artifact 15289634407. The reference verified CF signature, CG integrity, base and updated hashes. The HV header and exported XboxKrnlVersion confirm 17559 (2.0.17559.0). Combined firmware: 2031616 bytes, SHA-256 951ef69619fb0c6940480c245b999a014f9310e1d723f2a4fd6f83a77298f41c. Loaded kernel: 1769472 bytes, SHA-256 e1d1c87dbcbec01c71c5400cc129a462fa46738d267e29151a91c5354bdf6cb8, virtual base 80040000, entry 80123078.

The candidate receipt contains 3188 original PDATA boundaries, 921 populated exports (886 executable-section targets, 35 data-section targets), and all 519 expected reference ordinal/kind matches. Of the executable exports, 569 coincide with PDATA starts; the remaining 317 need independent function discovery/validation. The exact recovered image is now pinned in target.toml. No arbitrary candidate is promoted. The separate kernel Ghidra job regenerates the verified image locally, seeds original boundaries and exports, and publishes metadata only. Original imports within the kernel have not yet been inventoried; the Ghidra seed import manifest is explicitly empty pending that audit. DeviceAuth is still not reconstructed.

## Completed kernel Ghidra analysis (46211668996)

Job 141186550374 passed; artifact 15289814435. Exact image staging passed. All 3188 original PDATA entries were retained, and 3587 functions decompiled successfully, including 399 additional candidates. There were zero missing original seeds or failed decompilations. 624 unresolved candidates are explicitly not counted as verified code. The 921 exports include 886 function slots and 35 variable slots; 885 of the executable export slots resolve to a final Ghidra function entry, one does not. Function exports can alias the same address; these are slot counts, not unique function counts.

The first original RTL differential experiment executes only RtlCompareMemoryUlong (8008859C), RtlInitAnsiString (80086110), and RtlInitUnicodeString (80086150) on synthetic buffers through the bounded integer reference executor. It compares ABI return values or descriptor bytes against the current hosted implementations. Disagreements and unsupported instruction stops are counted separately from actual matches. The probe is not a whole-kernel boot and does not promote existing host adapters to faithful status.

### First original RTL differential result

Run 46212576861, job 141189353681: every one of 357 original calls returned normally. RtlCompareMemoryUlong: 21/289 hosted matches and 268 disagreements. RtlInitAnsiString and RtlInitUnicodeString each matched all 34 cases. The old hosted comparison counted equal words throughout the buffer rather than bytes in the matching prefix. The new original-address-associated kernel implementation in src/os/kernel/rtl_memory_17559.cpp stops at the first unequal word and returns the prefix byte length, with checked memory access. The hosted provider delegates aligned, bounded requests to this canonical algorithm; its existing unaligned and resource-limit policy is separate. A stricter differential gate now requires all 357 valid-input cases to match; non-word tails are reported separately. This is an ABI-output comparison, not a claim of exact volatile-register or hardware fault equivalence.

Run 46212731598 passed all 357 mandatory differential cases after the prefix correction. The tail experiment returned normally in all 12 cases, with nine disagreements attributable to the old hosted length-alignment rejection. The original processes complete words even with trailing byte counts; both the independent native provider and production pinned ReXGlue patch now implement that behavior. The mandatory gate expands to 1156 comparison cases and 68 string cases; an additional production SDK guest-export regression mirrors the original test matrix. These changes are unrelated to the still-unimplemented DeviceAuth service.

Run 46214534330 passed all 1224 original differential cases (1156 word comparison plus 68 string initialization). Commit 8b3e0810 installs the same prefix semantics in the pinned production SDK; its independent guest-export test is still a separate gate. The next experiment 46214642650 ran the actual byte comparison and fill exports. Byte comparison returned in 17 zero-length cases and stopped in 544 nonzero cases at xor instruction 80087DC4; fill stopped in all 68 cases at andi. instruction 80088EF0. These are missing integer reference-executor operations, not evidence of failure of the original routines. Add logical integer instruction support with explicit CR0/SO regressions and rerun; keep these two comparisons exploratory until full coverage succeeds.

Run 46214756359 (job 141196188914) returned normally from every original test call. RtlFillMemoryUlong matched all 68 guarded-buffer cases. RtlCompareMemory matched only 170 of 561 cases with the former hosted model. Its original behavior is a matching byte prefix, not a count of all equal byte positions. Commit a08d50e5 reconstructs that algorithm in the canonical kernel source and requires all 1853 valid-input differential cases to match. The production SDK patch now also corrects the byte comparison and includes a 561-case guest-export fixture. Scope remains bounded valid-input ABI results and output bytes, not exact CPU timing or hardware fault delivery.

## Native original three-module linkage

The independent native module mapper previously resolved dashboard/XAM relationships while treating 1490 kernel import slots as missing. The optional --kernel path now verifies the exact pinned recovered kernel digest, constructs a manifest from its PE sections and ordinal exports, maps the original kernel beside XAM and dashboard, verifies section permissions and unchanged original import words, and requires all 1490 original kernel slots (519 ordinals) to resolve to mapped targets. Executable thunk targets must be in executable sections. The existing one non-executable XAM thunk remains explicitly distinguished. A dedicated workflow reproduces the full three-module experiment; the older two-module baseline remains available. This is address resolution and mapping, not import patching, kernel initialization, or a running OS. Device authorization remains unchanged. Run 46215327792, job 141198011906 passed: all 1490 kernel slots and 519 required ordinals resolved, 921 original kernel exports (886 executable, 35 data), zero missing kernel slots. Original XAM links retained 1043 resolved slots and one known non-executable thunk.

## Next RTL differential group

The original RTL probe now also compares guarded-buffer writes, counted descriptors and ABI results for RtlCopyString, RtlCopyUnicodeString, RtlCompareStringN, RtlComputeCrc32, RtlMultiByteToUnicodeN and RtlUnicodeToMultiByteN. These are exploratory until all original instructions are supported and the compared outputs match. Inputs are bounded synthetic ASCII strings, capacities and CRC seeds; no real user data or security routines are exercised. Existing 1853 mandatory cases remain enforced.

Run 46215498922 established 100/100 ANSI copy and 99/99 for each conversion, in addition to the original 1853 mandatory cases. RtlCompareStringN initially matched 74/162; correcting the length difference after an equal common prefix in the independent hosted model yielded 162/162 in run 46215603794. The NOR and indexed halfword store were implemented and independently regression-tested; Unicode copy now completes 56/100 cases (26 matches, 30 output differences, 44 unsupported lbzu stops); CRC completes only 3 zero-length cases and stops at lbzx for 192. These new byte-load forms are being added with explicit tests, and the Unicode copy probe now identifies the first differing output byte rather than only reporting the descriptor. The production Metro I/O regression for the two earlier comparison corrections passed 9972 assertions in 110 cases in run 46214933598. No production change for RtlCompareStringN is claimed yet.

Run 46215716267 confirmed the new byte loads: CRC matched 195/195; the four other completed counted-string/conversion groups also remain fully matched. Unicode copy remains at 26/100: the 44 stopped cases now reach stbu (8010CCE4, 9CE30001), and the first recorded output differences show the original writes a zero where the hosted destination retains 5A. This pass adds stbu with explicit byte, update, alias and invalid-form checks, and tests a provisional spare-capacity UTF-16 terminator policy. The five completed groups (655 cases) are now mandatory, bringing the enforced matrix to 2508 cases; Unicode remains exploratory until the new results validate its exact policy. Production SDK changes for these newer routines are not claimed.

Run 46219614749 (job 141211191409) validates all 2608 cases: Unicode copy returned and matched 100/100, including guarded bytes, truncation, empty counted strings and null source. Its spare-capacity terminator is now mandatory. The pinned production SDK patch also adopts the measured length difference and UTF-16 terminator behavior, with real guest-thread comparison, copy and CRC regressions. Its CI result is a separate gate; the reference differential does not establish production execution or non-ASCII/embedded-NUL semantics beyond the tested domain.

## Original kernel entry execution

The next priority is the actual PE entry at 80123078, not additional utility-only coverage. The dedicated entry probe uses the pinned image and section permissions, with two independently reset profiles: zero-state and an explicitly synthetic stack/LR. Neither is a recovered bootloader handoff. It invokes the bounded integer executor with no hosted imports or fabricated MMIO/privileged state, reports the exact stop and last trace addresses, and uploads only diagnostic metadata. A successful workflow means reproducible observation, not successful boot. The next step is to classify the first unsupported instruction or missing machine-state dependency against original evidence.

The production SDK build on c323dd1 failed at the counted-string memchr call (MappedString::GetValue returns string_view); use the mapped char pointer conversion instead. Original RTL results and native reconstruction passed independently.

Run 46231745890 (job 141248846321) establishes that PE entry 80123078 is a two-instruction zero-return stub (li r3,0; blr), not a system initialization routine. The synthetic-stack profile returns normally after two retired instructions; zero-state returns to unmapped zero because LR is unset. Do not label this successful kernel boot. The actual startup handoff remains unidentified. The next audit builds a direct-call graph using original PDATA boundaries, ranks nonexported graph roots reaching loader/thread/boot-animation exports and lists unclassified linked branches from executable bytes outside PDATA. These are candidate paths, not proven boot roots; indirect dispatch, loader state and privileged hardware are not modeled. The graph output and tests are part of the original-entry workflow.

Run 46231902810 (job 141249339389) passed the graph tests and inventoried 6424 unique direct function-to-function edges. It identifies one nonexported root reaching both boot animation and thread creation: 800610E8 (820-byte PDATA function, one edge to AniStartBootAnimation 80061730 and two to ExCreateThread 80065F40). The .text section begins at 80061000; .xedata begins at 80060000. The next diagnostic executes both .text start and the candidate root with the same independent synthetic profiles, retaining the PE-stub baseline. The candidate is not established as the hardware boot entry merely because of call-graph reachability. Several public exports have zero PDATA direct callers, so additional wrapper/non-PDATA and indirect control flow remain necessary.
