#!/usr/bin/env python3
"""Correct the guest XEX backing and loaded header views in the pinned native host."""
import argparse
import subprocess
from pathlib import Path
from patch_rexglue_imports import REVISION

OLD = "    {\n        0x90000000,\n        0x9FFFFFFF,\n        0x0000000080000000ull,\n    },"
NEW = "    {\n        0x90000000,\n        0x9FFFFFFF,\n        // Independently allocated XEX heaps must not share backing bytes.\n        // In particular native dispatch tables in the 64 KiB heap cannot\n        // overwrite loaded images in the 4 KiB heap.\n        0x0000000090000000ull,\n    },"
HEADER_OLD = """  module.user.guest_xex_header = memory->SystemHeapAlloc(static_cast<u32>(header.size()));

  u8* xex_header_ptr = memory->TranslateVirtual(module.user.guest_xex_header);
  std::memcpy(xex_header_ptr, header.data(), header.size());"""
HEADER_NEW = """  if (header.size() < sizeof(XEXHeader) || header.size() > UINT32_MAX)
    return X_STATUS_UNSUCCESSFUL;
  const bool xex2 = image.GetHeader().magic == kXEX2Signature;
  const u32 security_offset = image.GetHeader().security_offset;
  if (xex2 &&
      u64{security_offset} + offsetof(XEXSecurityInfoHeader, page_descriptors) > header.size())
    return X_STATUS_UNSUCCESSFUL;

  const u32 guest_header = memory->SystemHeapAlloc(static_cast<u32>(header.size()));
  if (!guest_header) return X_STATUS_NO_MEMORY;
  const u64 guest_security = u64{guest_header} + security_offset;
  if (xex2 && guest_security > UINT32_MAX) {
    memory->SystemHeapFree(guest_header);
    return X_STATUS_UNSUCCESSFUL;
  }
  u8* xex_header_ptr = memory->TranslateVirtual(guest_header);
  std::memcpy(xex_header_ptr, header.data(), header.size());
  // Original XAM 816E1E74 dereferences the loaded XEX2 header's +0x10
  // field as a guest address. The parsed file header retains its offset.
  if (xex2)
    reinterpret_cast<XEXHeader*>(xex_header_ptr)->security_offset = static_cast<u32>(guest_security);
  module.user.guest_xex_header = guest_header;"""

def corrected(source):
    if source.count(OLD)!=1 or NEW in source:
        raise ValueError("unexpected XEX backing view")
    if "0x120000000ull" not in source:
        raise ValueError("backing mapping extent must cover the independent view")
    return source.replace(OLD,NEW,1)

def patch_loaded_header(source):
    if source.count(HEADER_OLD)!=1 or HEADER_NEW in source:
        raise ValueError("unexpected hosted XEX header setup")
    return source.replace(HEADER_OLD,HEADER_NEW,1)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sdk",type=Path)
    p.add_argument("--tests",type=Path,required=True)
    a=p.parse_args()
    if subprocess.check_output(["git","-C",str(a.sdk),"rev-parse","HEAD"],text=True).strip()!=REVISION:
        raise ValueError("unexpected SDK revision")
    path=a.sdk/"src/kernel/memory.cpp"
    loader=a.sdk/"src/kernel/user_module.cpp"
    test=a.sdk/"tests/unit/kernel/function_dispatcher_test.cpp"
    source=corrected(path.read_text())
    loader_source=patch_loaded_header(loader.read_text())
    original=test.read_text()
    if "metro_xex_isolation" in original:raise ValueError("regression already staged")
    path.write_text(source)
    loader.write_text(loader_source)
    test.write_text(original+"\n"+a.tests.read_text())
    subprocess.run(["git","-C",str(a.sdk),"diff","--check"],check=True)
if __name__=="__main__":main()
