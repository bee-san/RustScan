# Recordings for the README. Private lab only.
S=${LAB:?set LAB to a scratch folder}
sed 's/200 22=SSH-2.0-fridge 8080/200 22=SSH-2.0-fridge 6379=+PONG 8080/' $S/lab/up.sh > $S/lab/up2.sh
grep -c 6379 $S/lab/up2.sh; bash $S/lab/up2.sh; cp $S/src/RustScan/examples/scripts/* $S/home/.rustscan_scripts/
rec(){ o=$1; c=$2; r=$3; k=$4; shift 4; podman exec -w /home/you -e LIM=90 w7-scan python3 /lab/rec.py /out/rm-$o.json $c $r "$k" -- "$@"; }
for i in 1 2 3 4 5; do rec one-$i 100 60 '[]' rustscan -a teapot.lab --scripts none --no-banner; done
H=kettle.lab,teapot.lab,printer.lab,fridge.lab
for i in 1 2 3 4 5; do rec four-$i 100 60 '[]' rustscan -a $H --scripts none --no-banner; done
for i in 1 2 3 4 5; do rec syn-$i 100 60 '[]' rustscan -a teapot.lab --scan-type syn --scripts none --no-banner; done
for i in 1 2 3; do rec nse-$i 120 60 '[]' rustscan -a $H --nse http-title --no-banner; done
sed 's/http/example/' $S/home/.rustscan_scripts.toml > $S/home/all.toml; cat $S/home/all.toml
rec langs 160 60 '[]' rustscan -a fridge.lab --scripts custom --scripts-config all.toml --no-banner
rec tui 84 25 '[[1.2,"\u001b[B"],[2.2,"s"],[3.2,"\u001b[B"],[4.2,"\r"],[9,"q"]]' /cargo/tui/bin/rustscan --tui -a $H -b 1200
python3 $S/lab/show2.py
