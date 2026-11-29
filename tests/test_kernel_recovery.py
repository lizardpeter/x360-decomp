import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from recover_kernel_image import ce_blocks, split_loaded_image

class KernelRecoveryTests(unittest.TestCase):
    def test_reject_bad_ce(self):
        with self.assertRaises(ValueError):ce_blocks(b"CE"+bytes(100))
    def test_reject_truncated_ce_record(self):
        data=bytearray(52)
        data[:4]=b"CE\x07\x60"
        data[12:16]=len(data).to_bytes(4,"big")
        data[40:44]=(1179648).to_bytes(4,"big")
        data[48:52]=b"\x00\x01\x80\x00"
        with self.assertRaisesRegex(ValueError,"invalid CE block extent"):ce_blocks(data)
    def test_reject_non_image(self):
        with self.assertRaises(ValueError):split_loaded_image(bytes(0x50000))

if __name__=="__main__":unittest.main()
