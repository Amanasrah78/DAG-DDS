#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repetitions="${DAGDDS_EVAL_REPETITIONS:-30}"
graph_repetitions="${DAGDDS_GRAPH_REPETITIONS:-200}"
dds_samples="${DAGDDS_DDS_SAMPLES:-200}"
dds_warmup="${DAGDDS_DDS_WARMUP:-20}"
remote_root="/tmp/dagdds-evaluation"
cyclonedds_prefix="/opt/cyclonedds/11.0.1"
standard_uri="file:///etc/cyclonedds/cyclonedds.xml"
plugin_uri="file://$remote_root/config/cyclonedds/plant-capability-secure.xml"
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="$repo_root/results/$run_id"

mkdir -p "$output_dir/raw" "$output_dir/logs"

cat >"$output_dir/protocol.env" <<EOF
run_id=$run_id
repetitions=$repetitions
graph_repetitions=$graph_repetitions
dds_samples=$dds_samples
dds_warmup=$dds_warmup
seed=20260801
EOF

for host in dagdds-plant dagdds-vendor dagdds-security; do
  ssh "$host" "hostnamectl --static; uname -m; nproc; grep PRETTY_NAME /etc/os-release; source /etc/profile.d/cyclonedds.sh; ddsperf -v 2>&1 | head -1 || true" \
    >"$output_dir/${host}-metadata.txt"
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$repo_root" -czf - \
    CMakeLists.txt config schemas/dagdds_types.idl apps plugins services tests tools |
    ssh "$host" "set -e; source /etc/profile.d/cyclonedds.sh; rm -rf '$remote_root'; mkdir -p '$remote_root'; tar -xzf - -C '$remote_root'; cmake -S '$remote_root' -B '$remote_root/build' -DCMAKE_PREFIX_PATH='$cyclonedds_prefix' -DDAGDDS_ENABLE_PERMIT_ISSUER_TESTS=OFF; cmake --build '$remote_root/build' --parallel" \
      >"$output_dir/logs/build-${host}.log" 2>&1
done

ssh dagdds-security "'$remote_root/build/dagdds_evaluation_graph_benchmark' '$graph_repetitions'" \
  >"$output_dir/raw/graph.csv"

ssh dagdds-security "'$remote_root/build/dagdds_evaluation_graph_benchmark' availability" \
  >"$output_dir/raw/availability.csv"

ssh dagdds-security "'$remote_root/build/dagdds_evaluation_permit_benchmark' /etc/dagdds/security/permit/permit-signer-cert.pem /etc/dagdds/security/permit/permit-signer-key.pem /etc/dagdds/security/permit/manifest-ca-cert.pem '$repetitions'" \
  >"$output_dir/raw/permit.csv"

printf 'run,benchmark,mode,iteration,latency_ns,payload_bytes\n' \
  >"$output_dir/raw/dds.csv"
printf 'run,mode,role,elapsed_s,user_s,system_s,max_rss_kib\n' \
  >"$output_dir/raw/resources.csv"

install_capability_state()
{
  ssh dagdds-plant "umask 077; printf '%s\n' \
    'DAGDDS-VERIFIED-CAPABILITY-STATE-V1' \
    'graph_epoch=1' \
    'capability|dagdds-vendor|4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e|0|dagdds.asset.compressor-7|publish|DAGDDS_ControlCommand|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-plant|2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1|0|dagdds.asset.compressor-7|subscribe|DAGDDS_ControlCommand|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-plant|2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1|0|dagdds.asset.compressor-7|publish|DAGDDS_ControlAcknowledgement|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    'capability|dagdds-vendor|4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e|0|dagdds.asset.compressor-7|subscribe|DAGDDS_ControlAcknowledgement|5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d|1|2000000000' \
    >/tmp/dagdds-evaluation-capability.state"
}

run_dds_mode()
{
  local mode="$1"
  local plant_uri="$standard_uri"
  local plant_environment=""
  local run requester_output responder_log requester_log
  if [[ "$mode" == "plugin" ]]; then
    install_capability_state
    plant_uri="$plugin_uri"
    plant_environment="DAGDDS_CAPABILITY_STATE=/tmp/dagdds-evaluation-capability.state DAGDDS_LOCAL_PARTICIPANT_FINGERPRINT=2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1"
  fi
  for ((run=1; run<=repetitions; run++)); do
    responder_log="$output_dir/logs/dds-${mode}-${run}-responder.log"
    requester_log="$output_dir/logs/dds-${mode}-${run}-requester.log"
    requester_output="$output_dir/logs/dds-${mode}-${run}.csv"
    ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; export LD_LIBRARY_PATH='$remote_root/build':\${LD_LIBRARY_PATH:-}; env $plant_environment CYCLONEDDS_URI='$plant_uri' /usr/bin/time -f '%e,%U,%S,%M' -o /tmp/dagdds-eval-responder.time '$remote_root/build/dagdds_evaluation_dds_benchmark' responder '$dds_samples' '$dds_warmup' '$mode'" >"$responder_log" 2>&1 &
    local responder_pid=$!
    sleep 1
    ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$standard_uri' /usr/bin/time -f '%e,%U,%S,%M' -o /tmp/dagdds-eval-requester.time '$remote_root/build/dagdds_evaluation_dds_benchmark' requester '$dds_samples' '$dds_warmup' '$mode'" >"$requester_output" 2>"$requester_log"
    wait "$responder_pid"
    awk -v run="$run" 'NR>1 {print run "," $0}' "$requester_output" >>"$output_dir/raw/dds.csv"
    ssh dagdds-plant 'cat /tmp/dagdds-eval-responder.time' | awk -v run="$run" -v mode="$mode" '{print run "," mode ",responder," $0}' >>"$output_dir/raw/resources.csv"
    ssh dagdds-vendor 'cat /tmp/dagdds-eval-requester.time' | awk -v run="$run" -v mode="$mode" '{print run "," mode ",requester," $0}' >>"$output_dir/raw/resources.csv"
  done
}

run_dds_mode baseline
run_dds_mode plugin

printf 'run,convergence_ns\n' >"$output_dir/raw/revocation.csv"
for ((run=1; run<=repetitions; run++)); do
  ssh dagdds-security 'rm -f /tmp/dagdds-eval-security-revocation.state /tmp/dagdds-eval-security-revocation.state.lock'
  ssh dagdds-plant 'rm -f /tmp/dagdds-eval-plant-revocation.state /tmp/dagdds-eval-plant-revocation.state.lock /tmp/dagdds-evaluation-capability.state'
  ssh dagdds-security "source /etc/profile.d/cyclonedds.sh; DAGDDS_REVOCATION_STATE=/tmp/dagdds-eval-security-revocation.state CYCLONEDDS_URI='$standard_uri' timeout 20s '$remote_root/build/dagdds_security_event_service' --count 1 --revoke-edge grant-vendor-control" >"$output_dir/logs/revocation-${run}-security.log" 2>&1 &
  revocation_pid=$!
  sleep 1
  ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; DAGDDS_REVOCATION_STATE=/tmp/dagdds-eval-plant-revocation.state DAGDDS_CAPABILITY_STATE=/tmp/dagdds-evaluation-capability.state CYCLONEDDS_URI='$standard_uri' timeout 20s '$remote_root/build/dagdds_plant_event_client'" >"$output_dir/logs/revocation-${run}-plant.log" 2>&1
  wait "$revocation_pid"
  convergence="$(sed -n 's/.*convergence_ns=\([-0-9]*\).*/\1/p' "$output_dir/logs/revocation-${run}-plant.log")"
  [[ "$convergence" =~ ^-?[0-9]+$ ]]
  printf '%s,%s\n' "$run" "$convergence" >>"$output_dir/raw/revocation.csv"
done

printf '%s\n' "$output_dir"
