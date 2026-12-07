# STFS driver contract (retail 17559)

Local profiles, saved content and DLC are STFS packages. XAM writes the package header itself and asks the kernel STFS driver to manage the volume inside. The hosted kernel had no writable volume, so profiles were written header-only (see metro-profile-native-integration.md). This page records the original contract, from the recovered retail kernel (`tools/recover_kernel_image.py`, image e1d1c87d…) and original XAM.

## StfsCreateDevice (ordinal 0x259, retail 800B04C8)

One 88-byte in/out request. XAM's general content mount (816808C8, six callers including profile and content creation) builds it:

| Offset | Size | Meaning |
|---:|---:|---|
| +0x00 | 8 | ANSI_STRING device name, passed to IoCreateDevice |
| +0x08 | 8 | Data start: package header size (header +0x340) rounded up to 4 KB (XAM 81680958) |
| +0x10 | 8 | Capacity in bytes, rounded to 1 MB; >>12 gives the block limit |
| +0x18 | 4 | Backing file object (the package file) |
| +0x1C | 0x24 | Volume descriptor copied from the header (+0x379); all zero for a new package |
| +0x40 | 4 | Stored at extension +0x34 |
| +0x44 | 4 | Size of XAM's private area in the device extension |
| +0x48 | 4 | Out: device object |
| +0x4C | 4 | Out: XAM's private area (extension + 0xC8 + 8 × cache entries) |
| +0x50 | 1 | Cache entries; fewer than 5 is STATUS_INVALID_PARAMETER |
| +0x51..+0x53 | 1 each | Flags (+0x53 stored at extension +0x77) |

The driver checks the backing volume's sector size (≤ 0x1000), creates the device (driver object 8004325C, type 0x3D, extension 0xC8 + 8 × cache + private size) and initialises the volume from the descriptor. Descriptor byte 2 bit 0 selects the read-only format.

## StfsControlDevice (ordinal 0x25A, retail 800B02B8)

`StfsControlDevice(device, command, argument)`; the extension is at device +0x18. Except for 0 and 1, a volume in an error state returns that error.

| Command | Retail | Meaning |
|---:|---|---|
| 0 | 80088FA0 | Lock the volume |
| 1 | 800890F8 | Unlock |
| 2 | 800B2F38, 800B0260, 800B2D60 | Commit: write changed blocks and hash tables, then flush |
| 3 | 800B0150 | Write the 0x24-byte volume descriptor to the argument |
| 4 | 800B2E18 | Discard uncommitted changes |
| 5 | — | Success, no action |
| > 5 | — | STATUS_INVALID_DEVICE_REQUEST (0xC0000010) |

Command 3 sets length 0x24, version 0; flags bit 0 read-only format, bit 1 active root table, bit 2 directory over-allocated (used < allocated), bit 3 directory index bounds valid (read-only volumes only); file table block count and first block; top hash (extension +0xA4); total blocks (+0x94); free blocks (+0x98 + +0x9C).

## Host implementation status

- `STFSVolume` (SDK fork, src/filesystem/stfs_volume.*): writable, transacted volume with copy-on-write data and alternating hash-table copies; descriptor built per command 3. Tested against the strict package parser and an independent hash-tree check.
- Still to do: a VFS provider over `STFSVolume` mounted at the request's device name over the backing file, and the two kernel exports above (device object layout as the existing host IoCreateDevice: 0x28 bytes, extension at +0x18).
