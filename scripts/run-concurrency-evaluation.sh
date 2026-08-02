#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repetitions="${DAGDDS_CONCURRENCY_REPETITIONS:-30}"
samples="${DAGDDS_CONCURRENCY_SAMPLES:-200}"
warmup="${DAGDDS_CONCURRENCY_WARMUP:-20}"
levels="${DAGDDS_CONCURRENCY_LEVELS:-1 2 4 8 16}"
remote_root="/tmp/dagdds-concurrency-evaluation"
cyclonedds_prefix="/opt/cyclonedds/11.0.1"
standard_uri="file:///etc/cyclonedds/cyclonedds.xml"
plugin_uri="file://$remote_root/config/cyclonedds/plant-capability-secure.xml"
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="$repo_root/results/concurrency-$run_id"

mkdir -p "$output_dir/raw" "$output_dir/logs" "$output_dir/summary"

cat >"$output_dir/protocol.env" <<EOF
run_id=$run_id
repetitions=$repetitions
samples_per_client=$samples
warmup_per_client=$warmup
concurrency_levels=$levels
condition_order=randomized_within_repetition
seed=20260802
EOF

for host in dagdds-plant dagdds-vendor; do
  ssh "$host" "hostnamectl --static; uname -m; nproc; grep PRETTY_NAME /etc/os-release; source /etc/profile.d/cyclonedds.sh; ddsperf -v 2>&1 | head -1 || true" \
    >"$output_dir/${host}-metadata.txt"
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$repo_root" -czf - \
    CMakeLists.txt config schemas/dagdds_types.idl apps plugins services tests tools |
    ssh "$host" "set -e; source /etc/profile.d/cyclonedds.sh; rm -rf '$remote_root'; mkdir -p '$remote_root'; tar -xzf - -C '$remote_root'; cmake -S '$remote_root' -B '$remote_root/build' -DCMAKE_PREFIX_PATH='$cyclonedds_prefix' -DDAGDDS_ENABLE_PERMIT_ISSUER_TESTS=OFF; cmake --build '$remote_root/build' --parallel" \
      >"$output_dir/logs/build-${host}.log" 2>&1
done

install_capability_state()
{
  ssh dagdds-plant "umask 077; printf '%s\n' \
    'DAGDDS-VERIFIED-CAPABILITY-STATE-V1' \
    'graph_epoch=1' \
    'capability|dagdds-vendor|4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e|0|dagdds.asset.compressor-7|publish|DAGDDS_ControlCommand|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-plant|2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1|0|dagdds.asset.compressor-7|subscribe|DAGDDS_ControlCommand|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-plant|2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1|0|dagdds.asset.compressor-7|publish|DAGDDS_ControlAcknowledgement|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-vendor|4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e|0|dagdds.asset.compressor-7|subscribe|DAGDDS_ControlAcknowledgement|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    >/tmp/dagdds-concurrency-capability.state" </dev/null
}

printf 'run,benchmark,mode,clients,client,iteration,latency_ns,payload_bytes,total_samples\n' \
  >"$output_dir/raw/concurrency.csv"
printf 'run,order,mode,clients,status\n' \
  >"$output_dir/raw/conditions.csv"

schedule="$output_dir/schedule.csv"
ruby -e '
  repetitions = Integer(ARGV.shift)
  levels = ARGV.map { |value| Integer(value) }
  puts "run,order,mode,clients"
  1.upto(repetitions) do |run|
    conditions = %w[baseline plugin].product(levels)
    conditions.shuffle!(random: Random.new(20_260_802 + run))
    conditions.each_with_index do |(mode, clients), order|
      puts [run, order + 1, mode, clients].join(",")
    end
  end
' "$repetitions" $levels >"$schedule"

while IFS=, read -r run order mode clients; do
  [[ "$run" == "run" ]] && continue
  plant_uri="$standard_uri"
  plant_environment=""
  if [[ "$mode" == "plugin" ]]; then
    install_capability_state
    plant_uri="$plugin_uri"
    plant_environment="DAGDDS_CAPABILITY_STATE=/tmp/dagdds-concurrency-capability.state DAGDDS_LOCAL_PARTICIPANT_FINGERPRINT=2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1"
  fi

  total=$((clients * (samples + warmup)))
  responder_log="$output_dir/logs/run-${run}-${order}-${mode}-${clients}-responder.log"
  requester_log="$output_dir/logs/run-${run}-${order}-${mode}-${clients}-requester.log"
  requester_output="$output_dir/logs/run-${run}-${order}-${mode}-${clients}.csv"

  ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; export LD_LIBRARY_PATH='$remote_root/build':\${LD_LIBRARY_PATH:-}; env $plant_environment CYCLONEDDS_URI='$plant_uri' timeout 90s '$remote_root/build/dagdds_evaluation_dds_benchmark' responder '$total' 0 '$mode'" \
    </dev/null >"$responder_log" 2>&1 &
  responder_pid=$!
  sleep 1

  if ! ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$standard_uri' timeout 90s '$remote_root/build/dagdds_evaluation_concurrency_benchmark' '$clients' '$samples' '$warmup' '$mode'" \
    </dev/null >"$requester_output" 2>"$requester_log"; then
    wait "$responder_pid" || true
    printf '%s,%s,%s,%s,fail\n' "$run" "$order" "$mode" "$clients" \
      >>"$output_dir/raw/conditions.csv"
    cat "$requester_log" >&2
    cat "$responder_log" >&2
    exit 1
  fi
  wait "$responder_pid"

  awk -v run="$run" 'NR>1 {print run "," $0}' "$requester_output" \
    >>"$output_dir/raw/concurrency.csv"
  printf '%s,%s,%s,%s,pass\n' "$run" "$order" "$mode" "$clients" \
    >>"$output_dir/raw/conditions.csv"
  echo "run=$run order=$order mode=$mode clients=$clients: PASS"
done <"$schedule"

"$repo_root/scripts/summarize-concurrency.rb" "$output_dir"
printf '%s\n' "$output_dir"
