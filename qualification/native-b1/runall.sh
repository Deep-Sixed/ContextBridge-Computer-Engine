#!/bin/sh
# Run every native B1 item in order at the current harness commit (as root, on a disposable host).
cd "$(dirname "$0")" || exit 1
for item in provenance process_files storage network quic content download transparency cancellation \
            resources g1 keys prompts deny deny_context switches features; do
  echo "== $item"; ./run.sh "$item" || echo "FAILED $item"
done
echo "== egress"; ./egress.sh
