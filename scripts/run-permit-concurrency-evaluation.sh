#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repetitions="${DAGDDS_PERMIT_CONCURRENCY_REPETITIONS:-30}"
samples="${DAGDDS_PERMIT_CONCURRENCY_SAMPLES:-200}"
warmup="${DAGDDS_PERMIT_CONCURRENCY_WARMUP:-20}"
levels="${DAGDDS_PERMIT_CONCURRENCY_LEVELS:-1 2 4 8 16}"
remote_root="/tmp/dagdds-permit-concurrency-evaluation"
cyclonedds_prefix="/opt/cyclonedds/11.0.1"
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="$repo_root/results/permit-concurrency-$run_id"

mkdir -p "$output_dir/raw" "$output_dir/logs" "$output_dir/summary"

cat >"$output_dir/protocol.env" <<EOF
run_id=$run_id
repetitions=$repetitions
samples_per_worker=$samples
warmup_per_worker=$warmup
concurrency_levels=$levels
condition_order=randomized_within_repetition
seed=20260803
EOF

ssh dagdds-security "hostnamectl --static; uname -m; nproc; grep PRETTY_NAME /etc/os-release; openssl version" \
  >"$output_dir/dagdds-security-metadata.txt"
COPYFILE_DISABLE=1 tar --no-xattrs -C "$repo_root" -czf - \
  CMakeLists.txt config schemas/dagdds_types.idl apps plugins services tests tools |
  ssh dagdds-security "set -e; source /etc/profile.d/cyclonedds.sh; rm -rf '$remote_root'; mkdir -p '$remote_root'; tar -xzf - -C '$remote_root'; cmake -S '$remote_root' -B '$remote_root/build' -DCMAKE_PREFIX_PATH='$cyclonedds_prefix' -DDAGDDS_ENABLE_PERMIT_ISSUER_TESTS=OFF; cmake --build '$remote_root/build' --parallel" \
    >"$output_dir/logs/build-dagdds-security.log" 2>&1

printf 'run,clients,client,iteration,latency_ns,bytes,status\n' \
  >"$output_dir/raw/permit-concurrency.csv"
printf 'run,order,clients,status\n' >"$output_dir/raw/conditions.csv"

schedule="$output_dir/schedule.csv"
ruby -e '
  repetitions = Integer(ARGV.shift)
  levels = ARGV.map { |value| Integer(value) }
  puts "run,order,clients"
  1.upto(repetitions) do |run|
    levels.shuffle(random: Random.new(20_260_803 + run)).each_with_index do |clients, order|
      puts [run, order + 1, clients].join(",")
    end
  end
' "$repetitions" $levels >"$schedule"

while IFS=, read -r run order clients; do
  [[ "$run" == "run" ]] && continue
  condition_output="$output_dir/logs/run-${run}-${order}-${clients}.csv"
  condition_log="$output_dir/logs/run-${run}-${order}-${clients}.log"
  total_iterations=$((samples + warmup))

  if ! ssh dagdds-security bash -s -- \
    "$clients" "$total_iterations" \
    "$remote_root/build/dagdds_evaluation_permit_benchmark" \
    /etc/dagdds/security/permit/permit-signer-cert.pem \
    /etc/dagdds/security/permit/permit-signer-key.pem \
    /etc/dagdds/security/permit/manifest-ca-cert.pem \
    <"$repo_root/scripts/permit-concurrency-remote.sh" \
    >"$condition_output" 2>"$condition_log"; then
    printf '%s,%s,%s,fail\n' "$run" "$order" "$clients" \
      >>"$output_dir/raw/conditions.csv"
    cat "$condition_log" >&2
    exit 1
  fi

  awk -F, -v run="$run" -v clients="$clients" -v warmup="$warmup" \
    '$2 >= warmup {
       print run "," clients "," $1 "," $2 - warmup "," $3 "," $4 "," $5
     }' "$condition_output" >>"$output_dir/raw/permit-concurrency.csv"
  printf '%s,%s,%s,pass\n' "$run" "$order" "$clients" \
    >>"$output_dir/raw/conditions.csv"
  echo "run=$run order=$order permit_workers=$clients: PASS"
done <"$schedule"

"$repo_root/scripts/summarize-permit-concurrency.rb" "$output_dir"
printf '%s\n' "$output_dir"
