import hashlib
import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from audit_kernel_candidate import inventory,BASE

def fixture():
    b=bytearray(0x4000)
    b[:2]=b"MZ";struct.pack_into("<I",b,0x3c,0x80)
    b[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HH",b,0x84,0x1f2,2)
    struct.pack_into("<H",b,0x94,0xe0)
    o=0x98
    struct.pack_into("<H",b,o,0x10b)
    for offset,value in [(16,0x1000),(28,BASE),(56,len(b)),(60,0x400),(92,16),(96,0x2000),(100,0x100),(120,0x2100),(124,8)]:
        struct.pack_into("<I",b,o+offset,value)
    for i,(name,rva,flags) in enumerate([(b".text",0x1000,0x60000020),(b".rdata",0x2000,0x40000040)]):
        q=o+0xe0+i*40
        b[q:q+len(name)]=name
        struct.pack_into("<IIII",b,q+8,0x1000,rva,0x1000,rva)
        struct.pack_into("<I",b,q+36,flags)
    struct.pack_into("<III",b,0x2010,1,2,0) # base, functions, names
    struct.pack_into("<I",b,0x201c,0x2040)
    struct.pack_into("<II",b,0x2040,0x1000,0x2200)
    struct.pack_into(">II",b,0x2100,BASE+0x1000,0x100)
    return b

def run(b):
    return inventory(b,hashlib.sha256(b).hexdigest(),{1:{"name":"Example","reference_kind":"function"},2:{"name":"Data","reference_kind":"variable"},3:{"reference_kind":"function"}})

class KernelCandidateTests(unittest.TestCase):
    def test_candidate_never_promotes_identity(self):
        r=run(fixture())
        self.assertEqual(r["state"],"structural-candidate")
        self.assertFalse(r["retail_17559_identity_verified"])
        self.assertEqual(r["pdata_functions"],1)
        self.assertEqual(r["matching_export_kinds"],2)
        self.assertEqual(r["unmatched_reference_ordinals"],["0003"])
    def test_wrong_hash_and_non_pe(self):
        with self.assertRaises(ValueError):inventory(fixture(),"0"*64,{})
        with self.assertRaises(ValueError):run(b"CE"+bytes(100))
    def test_outside_export_and_overlapping_sections(self):
        b=fixture();struct.pack_into("<I",b,0x2040,0x4000)
        with self.assertRaises(ValueError):run(b)
        b=fixture();struct.pack_into("<I",b,0x98+0xe0+40+12,0x1000)
        with self.assertRaises(ValueError):run(b)
    def test_incomplete_image(self):
        with self.assertRaises(ValueError):run(fixture()[:-1])

if __name__=="__main__":
    unittest.main()
