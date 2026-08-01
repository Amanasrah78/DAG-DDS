#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
remote_root="/tmp/dagdds-typed-apps-validation"
cyclonedds_prefix="/opt/cyclonedds/11.0.1"
cyclonedds_uri="file:///etc/cyclonedds/cyclonedds.xml"
security_revocation_state="/tmp/dagdds-security-revocation.state"
plant_revocation_state="/tmp/dagdds-plant-revocation.state"
plant_replay_state="/tmp/dagdds-plant-replay.state"
log_dir="$(mktemp -d)"

trap 'rm -rf -- "$log_dir"' EXIT

hosts=(
  dagdds-plant
  dagdds-vendor
  dagdds-security
)

deploy_and_build()
{
  local host="$1"
  local permit_tests="OFF"

  if [[ "$host" == "dagdds-security" ]]; then
    permit_tests="ON"
  fi

  echo "===== build: ${host} ====="

  COPYFILE_DISABLE=1 tar --no-xattrs -C "$repo_root" -czf - \
    CMakeLists.txt \
    config \
    schemas/dagdds_types.idl \
    apps \
    plugins \
    services \
    tests \
    tools |
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" "
    set -e
    source /etc/profile.d/cyclonedds.sh
    mkdir -p '$remote_root'
    tar -xzf - -C '$remote_root'
    cmake \
      -S '$remote_root' \
      -B '$remote_root/build' \
      -DCMAKE_PREFIX_PATH='$cyclonedds_prefix' \
      -DDAGDDS_ENABLE_PERMIT_ISSUER_TESTS='$permit_tests'
    cmake --build '$remote_root/build' --parallel
    ctest --test-dir '$remote_root/build' --output-on-failure
  "
}

run_participant_smoke()
{
  local host="$1"

  echo "===== participant smoke: ${host} ====="

  ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" "
    set -e
    source /etc/profile.d/cyclonedds.sh
    CYCLONEDDS_URI='$cyclonedds_uri' \
      '$remote_root/build/dagdds_security_participant_smoke'
  "
}

run_pair()
{
  local label="$1"
  local server_host="$2"
  local server_command="$3"
  local client_host="$4"
  local client_command="$5"
  local server_log="$log_dir/${label}-server.log"
  local client_log="$log_dir/${label}-client.log"
  local client_pattern="${6:-}"
  local server_pattern="${7:-}"
  local server_environment=""
  local client_environment=""
  local server_pid

  if [[ "$server_host" == "dagdds-security" ]]; then
    server_environment="DAGDDS_REVOCATION_STATE=$security_revocation_state DAGDDS_SIGNED_GRANT_BUNDLE=$remote_root/config/grants/grant-bundle.p7s"
  elif [[ "$server_host" == "dagdds-plant" ]]; then
    server_environment="DAGDDS_REVOCATION_STATE=$plant_revocation_state DAGDDS_REPLAY_STATE=$plant_replay_state"
  fi
  if [[ "$client_host" == "dagdds-security" ]]; then
    client_environment="DAGDDS_REVOCATION_STATE=$security_revocation_state DAGDDS_SIGNED_GRANT_BUNDLE=$remote_root/config/grants/grant-bundle.p7s"
  elif [[ "$client_host" == "dagdds-plant" ]]; then
    client_environment="DAGDDS_REVOCATION_STATE=$plant_revocation_state DAGDDS_REPLAY_STATE=$plant_replay_state"
  fi

  echo "===== ${label} ====="

  ssh -o BatchMode=yes -o ConnectTimeout=5 "$server_host" "
    source /etc/profile.d/cyclonedds.sh
    env $server_environment CYCLONEDDS_URI='$cyclonedds_uri' \
      timeout 35s $remote_root/build/$server_command
  " >"$server_log" 2>&1 &
  server_pid=$!

  sleep 2

  if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "$client_host" "
    source /etc/profile.d/cyclonedds.sh
    env $client_environment CYCLONEDDS_URI='$cyclonedds_uri' \
      timeout 35s $remote_root/build/$client_command
  " >"$client_log" 2>&1; then
    cat "$client_log"
    wait "$server_pid" || true
    cat "$server_log"
    echo "${label}: FAIL" >&2
    return 1
  fi

  if ! wait "$server_pid"; then
    cat "$client_log"
    cat "$server_log"
    echo "${label}: FAIL" >&2
    return 1
  fi

  if [[ -n "$client_pattern" ]] &&
     ! grep -Fq -- "$client_pattern" "$client_log"; then
    cat "$client_log"
    cat "$server_log"
    echo "${label}: FAIL: missing client evidence" >&2
    return 1
  fi

  if [[ -n "$server_pattern" ]] &&
     ! grep -Fq -- "$server_pattern" "$server_log"; then
    cat "$client_log"
    cat "$server_log"
    echo "${label}: FAIL: missing server evidence" >&2
    return 1
  fi

  cat "$client_log"
  cat "$server_log"
  echo "${label}: PASS"
}

run_control_with_authorization()
{
  local security_log="$log_dir/control-security.log"
  local plant_log="$log_dir/control-plant.log"
  local vendor_log="$log_dir/control-vendor.log"
  local security_pid
  local plant_pid

  echo "===== control with local permit validation ====="

  ssh -o BatchMode=yes -o ConnectTimeout=5 dagdds-security "
    source /etc/profile.d/cyclonedds.sh
    export DAGDDS_REVOCATION_STATE='$security_revocation_state'
    export DAGDDS_SIGNED_GRANT_BUNDLE='$remote_root/config/grants/grant-bundle.p7s'
    CYCLONEDDS_URI='$cyclonedds_uri' \
      timeout 35s '$remote_root/build/dagdds_security' --count 1
  " >"$security_log" 2>&1 &
  security_pid=$!

  ssh -o BatchMode=yes -o ConnectTimeout=5 dagdds-plant "
    source /etc/profile.d/cyclonedds.sh
    export DAGDDS_REVOCATION_STATE='$plant_revocation_state'
    export DAGDDS_REPLAY_STATE='$plant_replay_state'
    CYCLONEDDS_URI='$cyclonedds_uri' \
      timeout 35s '$remote_root/build/dagdds_plant_control_service' --count 1
  " >"$plant_log" 2>&1 &
  plant_pid=$!

  sleep 3

  ssh -o BatchMode=yes -o ConnectTimeout=5 dagdds-vendor "
    source /etc/profile.d/cyclonedds.sh
    CYCLONEDDS_URI='$cyclonedds_uri' \
      timeout 35s '$remote_root/build/dagdds_vendor_control_client'
  " >"$vendor_log" 2>&1

  wait "$plant_pid"
  wait "$security_pid"

  cat "$vendor_log"
  cat "$plant_log"
  cat "$security_log"

  grep -Fq 'accepted=true reason=signed permit validated' "$plant_log"
  grep -Fq 'permit_status=ok permit_issued=true final_allowed=true' \
    "$security_log"
  echo "control with local permit validation: PASS"
}

run_replay_test()
{
  local security_log="$log_dir/replay-security.log"
  local plant_log="$log_dir/replay-plant.log"
  local first_log="$log_dir/replay-first.log"
  local second_log="$log_dir/replay-second.log"
  local security_pid plant_pid

  echo "===== persistent permit replay protection ====="
  ssh dagdds-security "source /etc/profile.d/cyclonedds.sh; export DAGDDS_REVOCATION_STATE='$security_revocation_state'; export DAGDDS_SIGNED_GRANT_BUNDLE='$remote_root/config/grants/grant-bundle.p7s'; CYCLONEDDS_URI='$cyclonedds_uri' timeout 45s '$remote_root/build/dagdds_security' --count 2" >"$security_log" 2>&1 &
  security_pid=$!
  ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; export DAGDDS_REVOCATION_STATE='$plant_revocation_state'; export DAGDDS_REPLAY_STATE='$plant_replay_state'; CYCLONEDDS_URI='$cyclonedds_uri' timeout 45s '$remote_root/build/dagdds_plant_control_service' --count 2" >"$plant_log" 2>&1 &
  plant_pid=$!
  sleep 3
  ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$cyclonedds_uri' timeout 35s '$remote_root/build/dagdds_vendor_control_client' --command-id replay-control-001" >"$first_log" 2>&1
  ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$cyclonedds_uri' timeout 35s '$remote_root/build/dagdds_vendor_control_client' --command-id replay-control-001 --expect-denied" >"$second_log" 2>&1
  wait "$plant_pid"; wait "$security_pid"
  cat "$first_log"; cat "$second_log"; cat "$plant_log"; cat "$security_log"
  grep -Fq 'accepted=true reason=signed permit validated' "$first_log"
  grep -Fq 'accepted=false reason=permit replay detected' "$second_log"
  echo "persistent permit replay protection: PASS"
}

run_revoked_control_test()
{
  local security_log="$log_dir/revoked-security.log"
  local plant_log="$log_dir/revoked-plant.log"
  local vendor_log="$log_dir/revoked-vendor.log"
  local security_pid plant_pid

  echo "===== graph-epoch revocation enforcement ====="
  ssh dagdds-security "source /etc/profile.d/cyclonedds.sh; export DAGDDS_REVOCATION_STATE='$security_revocation_state'; export DAGDDS_SIGNED_GRANT_BUNDLE='$remote_root/config/grants/grant-bundle.p7s'; CYCLONEDDS_URI='$cyclonedds_uri' timeout 35s '$remote_root/build/dagdds_security' --count 1" >"$security_log" 2>&1 &
  security_pid=$!
  ssh dagdds-plant "source /etc/profile.d/cyclonedds.sh; export DAGDDS_REVOCATION_STATE='$plant_revocation_state'; export DAGDDS_REPLAY_STATE='$plant_replay_state'; CYCLONEDDS_URI='$cyclonedds_uri' timeout 35s '$remote_root/build/dagdds_plant_control_service' --count 1" >"$plant_log" 2>&1 &
  plant_pid=$!
  sleep 3
  ssh dagdds-vendor "source /etc/profile.d/cyclonedds.sh; CYCLONEDDS_URI='$cyclonedds_uri' timeout 35s '$remote_root/build/dagdds_vendor_control_client' --expect-denied" >"$vendor_log" 2>&1
  wait "$plant_pid"; wait "$security_pid"
  cat "$vendor_log"; cat "$plant_log"; cat "$security_log"
  grep -Fq 'accepted=false' "$vendor_log"
  grep -Fq 'revoked_edges=1 graph_supported=false' "$security_log"
  grep -Fq 'graph_epoch=2' "$security_log"
  echo "graph-epoch revocation enforcement: PASS"
}

reset_runtime_state()
{
  ssh dagdds-security "rm -f '$security_revocation_state' '$security_revocation_state.lock'"
  ssh dagdds-plant "rm -f '$plant_revocation_state' '$plant_revocation_state.lock' '$plant_replay_state' '$plant_replay_state.lock'"
}

echo "===== manifest source integrity ====="
"$repo_root/scripts/check-manifest-sources.sh"

echo "===== signed manifest verification ====="
"$repo_root/scripts/verify-resource-manifest.sh"

for host in "${hosts[@]}"; do
  deploy_and_build "$host"
done

reset_runtime_state

for host in "${hosts[@]}"; do
  run_participant_smoke "$host"
done

run_pair \
  telemetry \
  dagdds-vendor \
  "dagdds_vendor --count 3" \
  dagdds-plant \
  "dagdds_plant --count 3"

run_pair \
  diagnostics \
  dagdds-plant \
  "dagdds_plant_diagnostic_service --count 1" \
  dagdds-vendor \
  "dagdds_vendor_diagnostic_client"

run_pair \
  authorization \
  dagdds-security \
  "dagdds_security --count 1" \
  dagdds-plant \
  "dagdds_authorization_roundtrip_smoke" \
  "manifest_submitted=true permit_issued=true" \
  "authorization_ready=true permit_status=ok permit_issued=true final_allowed=true"

permit_id="$(
  grep -Eo 'permit=[0-9a-f]{64}' \
    "$log_dir/authorization-client.log" |
  head -n 1 |
  cut -d= -f2 || true
)"

if [[ ! "$permit_id" =~ ^[0-9a-f]{64}$ ]]; then
  echo "authorization: FAIL: invalid permit identifier" >&2
  exit 1
fi

ssh -o BatchMode=yes -o ConnectTimeout=5 dagdds-security "
  set -e
  openssl cms -verify \
    -inform DER \
    -binary \
    -purpose any \
    -CAfile /etc/dagdds/security/permit/manifest-ca-cert.pem \
    -in /var/lib/dagdds/permits/issued/${permit_id}.p7s \
    -out /dev/null
"
echo "permit artifact: PASS"

run_control_with_authorization

run_replay_test

run_pair \
  events \
  dagdds-security \
  "dagdds_security_event_service --count 1 --revoke-edge grant-vendor-control" \
  dagdds-plant \
  "dagdds_plant_event_client" \
  "graph_epoch=2" \
  "graph_epoch=2"

run_revoked_control_test

echo "TYPED DAG-DDS SECURITY TESTS: PASS"
