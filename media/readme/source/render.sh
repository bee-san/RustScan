# Builds, renders and packs everything into out/
set -e
cd "$(dirname "$0")"; V=python3; HF=hyperframes; mkdir -p out
$V build.py > build.log; $V make_audio.py
for p in hero nse tui tui-phone; do (cd $p; $HF render --quality looks -o raw.mp4 > render.log 2>&1); done
ffmpeg -y -v error -i hero/raw.mp4 -c:v copy -af "volume=5.5dB,aresample=192000,alimiter=limit=0.60:attack=2:release=60:level=false,aresample=48000,volume=1.2dB" -c:a aac -b:a 160k -movflags +faststart out/rustscan-hero.mp4
ffmpeg -y -v error -i nse/raw.mp4 -c:v copy -an -movflags +faststart out/rustscan-nse.mp4
ffmpeg -y -v error -i tui/raw.mp4 -c:v copy -an -movflags +faststart out/rustscan-tui.mp4
gif(){ ffmpeg -y -v error -i $1/raw.mp4 -vf "fps=12.5,scale=$2:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=$3:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" -loop 0 out/rustscan-$1.gif; }
gif hero 1200 128; gif nse 1200 128; gif tui 1200 64; gif tui-phone 800 64
for p in scripts adaptive scripts-phone adaptive-phone; do (cd $p; rm -rf snap; $HF snapshot --at 0.5 --output snap > /dev/null 2>&1; f=$(ls snap/frame-00* | head -1); ffmpeg -y -v error -i $f -vf "split[a][b];[a]palettegen=max_colors=200:stats_mode=full[p];[b][p]paletteuse=dither=none" ../out/$p.png); done
ls -la out; for f in out/*.mp4 out/*.gif out/*.png; do echo "$f $(ffprobe -v error -select_streams v -show_entries stream=width,height:format=duration -of csv=p=0 $f | tr '\n' ' ')"; done
ffmpeg -hide_banner -i out/rustscan-hero.mp4 -af loudnorm=print_format=json -f null - 2>&1 | grep -E 'input_(i|tp)'
