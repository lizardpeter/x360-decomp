import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from bootanim_pcm_evidence import analyze,reference_match,RATE,CHANNELS

class TestPCM(unittest.TestCase):
    def test_silence(self):
        d=analyze(bytes(RATE*CHANNELS*4),0)
        self.assertTrue(d["baseline_silent"])
        self.assertFalse(d["non_silent_output"])
    def test_actual_non_silent_activity(self):
        silence=bytes(RATE*CHANNELS*4)
        signal=struct.pack("<ff",.125,-.125)*(RATE//2)
        d=analyze(silence+signal,0)
        self.assertTrue(d["baseline_silent"])
        self.assertTrue(d["non_silent_output"])
        self.assertEqual(d["active_windows"],5)
        self.assertEqual(d["first_active_seconds"],1)
        self.assertFalse(d["audible_fidelity_verified"])
    def test_reject_click_and_invalid_samples(self):
        d=analyze(bytes(RATE*CHANNELS*4)+struct.pack("<ff",1.,1.),0)
        self.assertFalse(d["non_silent_output"])
        self.assertFalse(analyze(struct.pack("<ff",float("nan"),0),1)["finite_samples"])
        with self.assertRaises(ValueError):analyze(b"x",0)

class TestReference(unittest.TestCase):
    def setUp(self):
        import numpy as np
        self.np=np
        noise=np.random.default_rng(1).normal(0,.1,(RATE*3,CHANNELS))
        self.sound=np.cumsum(noise,axis=0)*.02
        self.sound-=self.sound.mean(axis=0)
    def capture(self,played):
        np=self.np
        return np.concatenate([np.zeros((RATE+123,CHANNELS)),played,np.zeros((RATE,CHANNELS))]).astype("<f4").tobytes()
    def test_finds_the_sound(self):
        r=reference_match(self.capture(self.sound*.5),self.sound)
        self.assertTrue(r["matched"])
        self.assertEqual(r["start_seconds"],round((RATE+123)/RATE,4))
        self.assertAlmostEqual(r["gain"],.5,4)
    def test_rejects_another_sound_a_gap_and_a_wrong_rate(self):
        np=self.np
        other=np.random.default_rng(2).normal(0,.1,self.sound.shape)
        self.assertFalse(reference_match(self.capture(other),self.sound)["matched"])
        gap=self.sound.copy();gap[RATE:RATE+RATE//2]=0
        self.assertFalse(reference_match(self.capture(gap),self.sound)["matched"])
        late=np.concatenate([self.sound[:RATE],np.zeros((4800,CHANNELS)),self.sound[RATE:]])
        self.assertFalse(reference_match(self.capture(late),self.sound)["matched"])
        self.assertFalse(reference_match(b"",self.sound)["matched"])
