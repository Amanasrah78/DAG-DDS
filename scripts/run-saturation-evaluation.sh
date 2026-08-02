#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repetitions="${DAGDDS_SATURATION_REPETITIONS:-30}"
warmup_seconds="${DAGDDS_SATURATION_WARMUP_SECONDS:-2}"
measurement_seconds="${DAGDDS_SATURATION_MEASUREMENT_SECONDS:-5}"
drain_seconds="${DAGDDS_SATURATION_DRAIN_SECONDS:-5}"
rates="${DAGDDS_SATURATION_RATES:-5000 10000 12500 15000 17500 20000 22500 25000}"
timeout_seconds=$((warmup_seconds + measurement_seconds + drain_seconds + 90))
remote_root="/tmp/dagdds-saturation-evaluation"
cyclonedds_prefix="/opt/cyclonedds/11.0.1"
standard_uri="file:///etc/cyclonedds/cyclonedds.xml"
plugin_uri="file://$remote_root/config/cyclonedds/plant-capability-secure.xml"
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="$repo_root/results/saturation-$run_id"

mkdir -p "$output_dir/raw" "$output_dir/logs" "$output_dir/summary"

cat >"$output_dir/protocol.env" <<EOF
run_id=$run_id
repetitions=$repetitions
warmup_seconds=$warmup_seconds
measurement_seconds=$measurement_seconds
drain_seconds=$drain_seconds
offered_rates=$rates
condition_order=randomized_within_repetition
seed=20260804
workload=open_loop_absolute_monotonic_deadlines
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
    >/tmp/dagdds-saturation-capability.state" </dev/null
}

printf 'run,order,mode,offered_rate,warmup_s,measurement_s,drain_s,scheduled,writes_attempted,writes_ok,write_failures,undispatched,deadline_misses,acked_by_end,acked_by_drain,completion_pct,delivered_ops_s,mean_rtt_ms,p50_rtt_ms,p95_rtt_ms,p99_rtt_ms,mean_write_us,p95_write_us,mean_lag_us,p95_lag_us,max_outstanding,admission_ms,status\n' \
  >"$output_dir/raw/saturation.csv"
printf 'run,order,mode,offered_rate,status\n' \
  >"$output_dir/raw/conditions.csv"

schedule="$output_dir/schedule.csv"
ruby -e '
  repetitions = Integer(ARGV.shift)
  rates = ARGV.map { |value| Integer(value) }
  puts "run,order,mode,offered_rate"
  1.upto(repetitions) do |run|
    conditions = %w[baseline plugin].product(rates)
    conditions.shuffle!(random: Random.new(20_260_804 + run))
    conditions.each_with_index do |(mode, rate), order|
      puts [run, order + 1, mode, rate].join(",")
    end
  end
' "$repetitions" $rates >"$schedule"

while IFS=, read -r run order mode offered_rate; do
  [[ "$run" == "run" ]] && continue
  plant_uri="$standard_uri"
  plant_environment=""
  if [[ "$mode" == "plugin" ]]; then
    install_capability_state
    plant_uri="$plugin_uri"
    plant_environment="DAGDDS_CAPABILITY_STATE=/tmp/dagdds-saturation-capability.state DAGDDS_LOCAL_PARTICIPANT_FINGERPRINT=2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1"
  fi

  prefix="run-${run}-${order}-${mode}-${offered_rate}"
  responder_log="$output_dir/logs/${prefix}-responder.log"
  requester_log="$output_dir/logs/${prefix}-requester.log"
  requester_output="$output_dir/logs/${prefix}.csv"

  ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; export LD_LIBRARY_PATH='$remote_root/build':\${LD_LIBRARY_PATH:-}; env $plant_environment CYCLONEDDS_URI='$plant_uri' timeout '${timeout_seconds}s' '$remote_root/build/dagdds_evaluation_saturation_benchmark' responder" \
    </dev/null >"$responder_log" 2>&1 &
  responder_pid=$!
  sleep 1

  if ! ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$standard_uri' timeout '${timeout_seconds}s' '$remote_root/build/dagdds_evaluation_saturation_benchmark' requester '$offered_rate' '$warmup_seconds' '$measurement_seconds' '$drain_seconds' '$mode'" \
    </dev/null >"$requester_output" 2>"$requester_log"; then
    kill "$responder_pid" 2>/dev/null || true
    wait "$responder_pid" 2>/dev/null || true
    printf '%s,%s,%s,%s,fail\n' "$run" "$order" "$mode" "$offered_rate" \
      >>"$output_dir/raw/conditions.csv"
    cat "$requester_log" >&2
    cat "$responder_log" >&2
    exit 1
  fi
  if ! wait "$responder_pid"; then
    printf '%s,%s,%s,%s,fail\n' "$run" "$order" "$mode" "$offered_rate" \
      >>"$output_dir/raw/conditions.csv"
    cat "$requester_log" >&2
    cat "$responder_log" >&2
    exit 1
  fi
  if [[ "$(awk -F, 'NR == 2 {print $26}' "$requester_output")" != "pass" ]]; then
    printf '%s,%s,%s,%s,fail\n' "$run" "$order" "$mode" "$offered_rate" \
      >>"$output_dir/raw/conditions.csv"
    cat "$requester_output" >&2
    cat "$requester_log" >&2
    exit 1
  fi

  awk -v run="$run" -v order="$order" 'NR == 2 {print run "," order "," $0}' \
    "$requester_output" >>"$output_dir/raw/saturation.csv"
  printf '%s,%s,%s,%s,pass\n' "$run" "$order" "$mode" "$offered_rate" \
    >>"$output_dir/raw/conditions.csv"
  echo "run=$run order=$order mode=$mode rate=$offered_rate: PASS"
done <"$schedule"

"$repo_root/scripts/summarize-saturation.rb" "$output_dir"
"$repo_root/scripts/plot-saturation.rb" "$output_dir"
printf '%s\n' "$output_dir"
