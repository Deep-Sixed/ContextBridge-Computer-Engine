#!/bin/sh
# Root wrapper for the egress item: runs it once without and once with an owner-match nftables rule
# that confines the qualification account to loopback, capturing non-loopback packets each time.
# Disposable host only; the table it adds is removed at the end.
set -u
cd "$(dirname "$0")"
uid=$(id -u b1run)
cap() { timeout 25 tcpdump -i eth0 -nn -c 200 "host 192.0.2.1 and not port 53" 2>/dev/null > "results/$1.txt" & }
NB1_PHASE=open; export NB1_PHASE
cap capture_open; ./run.sh egress; wait
nft add table inet nb1
nft add chain inet nb1 out '{ type filter hook output priority 0; policy accept; }'
nft add rule inet nb1 out meta skuid "$uid" oifname != lo counter reject
NB1_PHASE=confined; export NB1_PHASE
cap capture_confined; ./run.sh egress; wait
nft list table inet nb1 > results/nft_counters.txt
nft delete table inet nb1
