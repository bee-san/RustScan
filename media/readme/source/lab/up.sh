set -e
S=${LAB:?set LAB to a scratch folder}; I=localhost/rs-nmap
podman network create --internal --subnet 10.30.0.0/24 w7-lab
h(){ n=$1; ip=$2; shift 2; podman run -d --rm --init --name w7-$n --hostname $n --network w7-lab --ip $ip --cpus 1 --memory 256m $X -v $S/lab:/lab:ro $I python3 /lab/host.py "$@" >/dev/null; }
h kettle  10.30.0.10 "Kettle: descale me, coward" 200 1883
h teapot  10.30.0.11 "I'm a teapot" 418 
h printer 10.30.0.12 "Printer: out of magenta" 200 515 631 9100
h fridge  10.30.0.13 "Fridge: someone left the door open" 200 22=SSH-2.0-fridge 6379=+PONG 8080
X="--cap-add NET_ADMIN" h fort 10.30.0.14 "Fort: how did you get in here" 200 22=SSH-2.0-fort 443 8443
podman exec w7-fort sh -c 'iptables -A INPUT -p tcp -m multiport --dports 22,80,443,8443 -j ACCEPT; iptables -A INPUT -p tcp -j DROP; iptables -L INPUT -n'
AH="--add-host kettle.lab:10.30.0.10 --add-host teapot.lab:10.30.0.11 --add-host printer.lab:10.30.0.12 --add-host fridge.lab:10.30.0.13 --add-host fort.lab:10.30.0.14"
mkdir -p $S/home/.rustscan_scripts $S/out; cp $S/src/RustScan/examples/scripts/http_title.py $S/home/.rustscan_scripts/; echo 'tags = ["http"]' > $S/home/.rustscan_scripts.toml
podman run -d --rm --init --name w7-scan --hostname lab --network w7-lab --ip 10.30.0.2 --cpus 2 --memory 512m --ulimit nofile=8192:8192 --cap-add NET_RAW $AH -e HOME=/home/you -e TERM=xterm-256color -v $S/home:/home/you -v $S/lab:/lab:ro -v $S/rel/x/rustscan:/usr/local/bin/rustscan:ro -v $S/out:/out -v $S/cargo:/cargo:ro $I sleep infinity >/dev/null
podman ps --format '{{.Names}} {{.Networks}} [{{.Ports}}]'
