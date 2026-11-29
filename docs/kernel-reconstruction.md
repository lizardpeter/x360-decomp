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
