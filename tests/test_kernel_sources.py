import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_kernel_sources import header,layout

def component(data,offset,magic,version,size):
    data[offset:offset+2]=magic
    data[offset+2:offset+4]=version.to_bytes(2,"big")
    data[offset+12:offset+16]=size.to_bytes(4,"big")

class KernelSourceTests(unittest.TestCase):
    def fixture(self):
        ce=bytearray(352362)
        update=bytearray(507872)
        component(ce,0,b"CE",1888,len(ce))
        component(update,0,b"CF",17559,17760)
        component(update,17760,b"CG",17559,490102)
        update[-1]=1
        return ce,update
    def test_expected_layout(self):
        ce,update=self.fixture()
        r=layout(ce,update)
        self.assertEqual(r["base_header"]["version"],1888)
        self.assertEqual(r["update_headers"][1]["offset"],17760)
        self.assertEqual(r["unclassified_trailer_bytes"],10)
        self.assertFalse(r["trailer_all_zero"])
    def test_wrong_versions_magic_and_extents(self):
        for offset,mask in [(0,1),(3,1),(15,1),(17760,1),(17763,1),(17775,1)]:
            ce,update=self.fixture()
            update[offset]^=mask
            with self.assertRaises(ValueError):layout(ce,update)
    def test_truncated_components(self):
        ce,update=self.fixture()
        with self.assertRaises(ValueError):layout(ce[:-1],update)
        with self.assertRaises(ValueError):layout(ce,update[:-1])
        with self.assertRaises(ValueError):header(update,-1,b"CF",17559,17760)
        with self.assertRaises(ValueError):header(update,len(update)-15,b"CF",17559,17760)

if __name__=="__main__":
    unittest.main()
