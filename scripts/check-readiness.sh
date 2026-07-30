#!/usr/bin/env bash
set -u

hosts=(
  dagdds-plant
  dagdds-vendor
  dagdds-security
  dagdds-gateway
)

failures=0

for host in "${hosts[@]}"; do
  echo
  echo "===== ${host} ====="

  if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" 'bash -s' <<'REMOTE'
set -u

source /etc/profile.d/cyclonedds.sh 2>/dev/null || true
source /etc/profile.d/dagdds-cyclonedds-network.sh 2>/dev/null || true

printf 'hostname: '
hostnamectl --static

printf 'os: '
. /etc/os-release
printf '%s\n' "$PRETTY_NAME"

printf 'architecture: '
uname -m

printf 'cpu_count: '
nproc

printf 'memory: '
free -h | awk '/^Mem:/ {print $2 " total, " $7 " available"}'

printf 'root_disk: '
df -h / | awk 'NR==2 {print $2 " total, " $4 " available, " $5 " used"}'

echo 'ipv4_addresses:'
ip -4 -brief address | sed 's/^/  /'

printf 'ssh_service: '
systemctl is-active ssh

printf 'chrony_service: '
systemctl is-active chrony

printf 'time_status: '
chronyc tracking | awk -F: '/Leap status/ {
  gsub(/^[ \t]+/, "", $2);
  print $2
}'

printf 'vmware_timesync: '
vmware-toolbox-cmd timesync status 2>/dev/null || true

printf 'cyclonedds_version: '
pkg-config --modversion CycloneDDS 2>/dev/null || echo unavailable

printf 'idlc: '
command -v idlc || echo unavailable

printf 'ddsperf: '
command -v ddsperf || echo unavailable

printf 'cyclonedds_uri: '
printf '%s\n' "${CYCLONEDDS_URI:-unset}"

printf 'failed_units: '
systemctl --failed --no-legend | awk 'END {print NR}'

if [ "$(hostnamectl --static)" = "dagdds-gateway" ]; then
  printf 'ipv4_forwarding: '
  sysctl -n net.ipv4.ip_forward
fi
REMOTE
  then
    echo "ERROR: readiness check failed for ${host}" >&2
    failures=$((failures + 1))
  fi
done

echo
if [ "$failures" -eq 0 ]; then
  echo "READINESS CHECK PASSED: all hosts responded."
else
  echo "READINESS CHECK FAILED: ${failures} host(s) could not be checked." >&2
  exit 1
fi
