#!/usr/bin/env bash
set -euo pipefail

clients="$1"
iterations="$2"
benchmark="$3"
signer_cert="$4"
signer_key="$5"
ca_cert="$6"
work_dir="$(mktemp -d /tmp/dagdds-permit-concurrency.XXXXXX)"

trap 'rm -rf -- "$work_dir"' EXIT

pids=()
for ((client=0; client<clients; client++)); do
  "$benchmark" "$signer_cert" "$signer_key" "$ca_cert" "$iterations" \
    >"$work_dir/client-$client.csv" \
    2>"$work_dir/client-$client.log" &
  pids+=("$!")
done

for pid in "${pids[@]}"; do
  if ! wait "$pid"; then
    cat "$work_dir"/*.log >&2
    exit 1
  fi
done

for ((client=0; client<clients; client++)); do
  awk -F, -v client="$client" \
    'NR > 1 && $1 == "permit_verify" {
       print client "," $2 "," $3 "," $4 "," $5
     }' "$work_dir/client-$client.csv"
done
