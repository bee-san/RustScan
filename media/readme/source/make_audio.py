"""CC0 bed for the hero: the track's last bars, ending with the film."""
import json, subprocess, numpy as np
from scipy.io import wavfile
SR=48000; T=json.load(open('hero/timing.json')); END=T['END']; off=32*T['BAR']-END
m=np.frombuffer(subprocess.run(['ffmpeg','-v','error','-i','assets/music/8bit-bossa.mp3','-ac','2','-ar',str(SR),'-f','f32le','-'],capture_output=True,check=True).stdout,'f4').reshape(-1,2)[int(off*SR):][:int(END*SR)].copy()
t=np.arange(len(m))/SR; m*=np.interp(t,[0,.15,END-1.3,END-.02],[0,1,1,0])[:,None]; m*=.8/np.abs(m).max()
wavfile.write('hero/assets/music/bed.wav',SR,(m*32767).astype('i2')); print('bed',len(m)/SR)
