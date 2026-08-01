#!/usr/bin/env bash
set -euo pipefail

install_directories()
{
  local host="$1"
  shift
  ssh -t "$host" "sudo install -d -o dagdds -g dagdds -m 700 $*"
}

install_directories dagdds-security \
  /var/lib/dagdds/revocation

install_directories dagdds-plant \
  /var/lib/dagdds/revocation \
  /var/lib/dagdds/replay

ssh dagdds-security \
  'stat -c "%a %U:%G %n" /var/lib/dagdds/revocation'
ssh dagdds-plant \
  'stat -c "%a %U:%G %n" /var/lib/dagdds/revocation /var/lib/dagdds/replay'

echo "REVOCATION AND REPLAY STATE DIRECTORIES: DEPLOYED"
