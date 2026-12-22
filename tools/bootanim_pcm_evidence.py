#!/usr/bin/env python3
"""Measure captured host PCM without retaining or publishing original audio."""
import argparse
import array
import json
import math
import sys
import wave
from pathlib import Path

RATE=48000
CHANNELS=2
WINDOW=RATE//10
EPS=1e-5

def analyze(data,boot_exit):
    if len(data)%(4*CHANNELS):
        raise ValueError("partial stereo PCM frame")
    samples=array.array("f")
    samples.frombytes(data)
    if sys.byteorder!="little":samples.byteswap()
    frames=len(samples)//CHANNELS
    finite=all(math.isfinite(v) for v in samples)
    if not finite:
        return {"sample_rate":RATE,"channels":CHANNELS,"frames":frames,
                "finite_samples":False,"baseline_silent":False,
                "non_silent_output":False,"boot_exit":boot_exit}
    baseline=min(frames,RATE//2)
    baseline_peak=max((abs(v) for v in samples[:baseline*CHANNELS]),default=0)
    windows=[]
    for start in range(0,frames,WINDOW):
        part=samples[start*CHANNELS:min(start+WINDOW,frames)*CHANNELS]
        peak=max(map(abs,part),default=0)
        rms=math.sqrt(sum(v*v for v in part)/max(len(part),1))
        windows.append({"start_seconds":round(start/RATE,3),"peak":round(peak,8),
                        "rms":round(rms,8)})
    # Require sustained measurable activity, not a lone click or rounding
    # noise. The null sink baseline must contain at least half a second.
    active=[w for w in windows if w["start_seconds"]>=.5 and w["rms"]>=EPS]
    return {"sample_rate":RATE,"channels":CHANNELS,"frames":frames,
            "duration_seconds":round(frames/RATE,3),"finite_samples":True,
            "baseline_peak":baseline_peak,"baseline_silent":baseline==RATE//2 and baseline_peak<EPS,
            "non_silent_output":len(active)>=3,
            "active_windows":len(active),"first_active_seconds":active[0]["start_seconds"] if active else None,
            "last_active_seconds":active[-1]["start_seconds"] if active else None,
            "peak":max((w["peak"] for w in windows),default=0),
            "windows":windows,"boot_exit":boot_exit,"audible_fidelity_verified":False,
            "scope":"Actual native host sink output; not reference-decoded or substituted audio."}

MATCH=0.95

def reference_match(data,reference):
    """Find the original sound (float stereo frames, 48 kHz) in the captured host output.

    The best lag comes from the whole sound's cross-correlation; every second of it is then
    compared at that one lag, so a gap, a repeat or a wrong rate lowers its score. Seconds of the
    sound that are nearly silent (under 1% of its peak) say nothing and are not scored."""
    import numpy as np
    out=np.frombuffer(data,"<f4").reshape(-1,CHANNELS).astype(np.float64)
    ref=np.asarray(reference,dtype=np.float64)
    if len(out)<len(ref):
        return {"matched":False,"reason":"output shorter than the sound"}
    size=1<<(len(out)+len(ref)).bit_length()
    cross=sum(np.fft.irfft(np.fft.rfft(out[:,c],size)*np.conj(np.fft.rfft(ref[:,c],size)),size)
              for c in range(CHANNELS))[:len(out)-len(ref)+1]
    lag=int(np.argmax(cross))
    part=out[lag:lag+len(ref)]
    def score(a,b):
        norm=math.sqrt(float((a*a).sum())*float((b*b).sum()))
        return float((a*b).sum())/norm if norm else 0.0
    loud=0.01*float(np.abs(ref).max())
    seconds=[]
    for start in range(0,len(ref)-RATE//2,RATE):
        want=ref[start:start+RATE]
        if math.sqrt(float((want*want).mean()))>=loud:
            seconds.append(round(score(part[start:start+RATE],want),5))
    whole=score(part,ref)
    energy=float((ref*ref).sum())
    return {"matched":whole>=MATCH and bool(seconds) and min(seconds)>=MATCH,
            "correlation":round(whole,6),"per_second":seconds,"start_seconds":round(lag/RATE,4),
            "gain":round(float((part*ref).sum())/energy,5) if energy else 0.0,
            "threshold":MATCH}

def read_wave(path):
    import numpy as np
    with wave.open(str(path)) as w:
        if (w.getframerate(),w.getnchannels(),w.getsampwidth())!=(RATE,CHANNELS,2):
            raise ValueError("the reference must be 48 kHz 16-bit stereo")
        return np.frombuffer(w.readframes(w.getnframes()),"<i2").reshape(-1,CHANNELS)/32768.0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("pcm",type=Path)
    p.add_argument("--boot-exit",type=int,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--max-seconds",type=int,default=90,help="refuse a longer capture")
    p.add_argument("--reference",type=Path,help="the original sound, decoded (WAV), to find in the output")
    a=p.parse_args()
    if a.pcm.stat().st_size>RATE*CHANNELS*4*a.max_seconds:raise ValueError("PCM capture exceeded bound")
    data=a.pcm.read_bytes()
    report=analyze(data,a.boot_exit)
    if a.reference:
        report["reference"]={"file":a.reference.name,**reference_match(data,read_wave(a.reference))}
        report["audible_fidelity_verified"]=report["reference"]["matched"]
    a.output.write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":main()
