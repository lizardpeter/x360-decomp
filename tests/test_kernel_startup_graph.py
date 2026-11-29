import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from audit_kernel_startup_graph import direct_edges, distances

class KernelStartupGraph(unittest.TestCase):
    def test_calls_and_tail_branches(self):
        base=0x80040000
        image=bytearray(64)
        def put(offset,word):image[offset:offset+4]=word.to_bytes(4,"big")
        def branch(offset,target,link):put(offset,0x48000000|((target-offset)&0x03fffffc)|link)
        branch(0,16,1);branch(4,32,0) # nonterminal branch excluded
        branch(8,16,0) # terminal tail included
        branch(16,32,1);branch(32,16,1) # cycle
        fs=[{"address":f"{base+x:08X}","size":n} for x,n in [(0,12),(16,4),(32,4)]]
        edges,sites=direct_edges(image,base,fs)
        self.assertEqual(edges[base],{base+16})
        self.assertEqual(sites[base,base+16],[base,base+8])
        self.assertEqual(distances(edges,base+32),{base+32:0,base+16:1,base:2})
        self.assertNotIn(base,distances(edges,base+32,1))

if __name__=="__main__":unittest.main()
