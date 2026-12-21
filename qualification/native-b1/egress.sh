#!/bin/sh
# Root wrapper for the egress item: runs it once without and once with an owner-match nftables rule
# that confines the qualification account to loopback. Two captures on the host interface per phase:
# one filtered to the probe destination (kept as text), one of all outbound traffic on the interface
# (summarized by destination; it also contains other processes' traffic, so the per-account evidence is
# the nftables counter). Disposable host only; the table it adds is removed at the end.
set -u
cd "$(dirname "$0")"
uid=$(id -u b1run)
tmp=$(mktemp -d)
cap() {
  timeout 25 tcpdump -i eth0 -nn -c 200 "host 192.0.2.1 and not port 53" 2>/dev/null > "results/capture_$1.txt" &
  timeout 25 tcpdump -i eth0 -nn -q "src host 192.0.2.2" 2>/dev/null > "$tmp/all_$1.txt" &
}
NB1_PHASE=open; export NB1_PHASE
cap open; sleep 1; ./run.sh egress; wait
nft add table inet nb1
nft add chain inet nb1 out '{ type filter hook output priority 0; policy accept; }'
nft add rule inet nb1 out meta skuid "$uid" oifname != lo counter reject
NB1_PHASE=confined; export NB1_PHASE
cap confined; sleep 1; ./run.sh egress; wait
nft list table inet nb1 > results/nft_counters.txt
nft delete table inet nb1
python3 - "$tmp" <<'PY'
import collections, json, re, sys
out = {"note": "all outbound packets on eth0 during each phase, any process; destinations only"}
for phase in ("open", "confined"):
    c = collections.Counter()
    for line in open(f"{sys.argv[1]}/all_{phase}.txt"):
        m = re.search(r" > (\d+\.\d+\.\d+\.\d+)\.(\d+): (\w+)", line)
        if m:
            ip = m.group(1)
            if not ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.")):
                ip = "other-host"  # no infrastructure addresses in results
            c[f"{ip}:{m.group(2)}/{m.group(3).lower()}"] += 1
    out[phase] = {"packets": sum(c.values()), "by_destination": dict(sorted(c.items()))}
json.dump(out, open("results/capture_all_summary.json", "w"), indent=2, sort_keys=True)
PY
rm -rf "$tmp"
