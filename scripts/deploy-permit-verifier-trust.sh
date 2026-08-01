#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temporary_directory="/tmp/dagdds-permit-verifier-trust"

ssh dagdds-plant "mkdir -p '$temporary_directory'"
scp \
  "$repo_root/config/security/public/manifest-ca-cert.pem" \
  "$repo_root/config/security/public/permit-signer-cert.pem" \
  "dagdds-plant:$temporary_directory/"

ssh -t dagdds-plant "
  sudo install -d -o root -g root -m 755 \
    /etc/dagdds/security/permit
  sudo install -o root -g root -m 644 \
    '$temporary_directory/manifest-ca-cert.pem' \
    /etc/dagdds/security/permit/manifest-ca-cert.pem
  sudo install -o root -g root -m 644 \
    '$temporary_directory/permit-signer-cert.pem' \
    /etc/dagdds/security/permit/permit-signer-cert.pem
  rm -rf -- '$temporary_directory'
  openssl verify \
    -CAfile /etc/dagdds/security/permit/manifest-ca-cert.pem \
    /etc/dagdds/security/permit/permit-signer-cert.pem
  stat -c '%a %U:%G %n' /etc/dagdds/security/permit/*.pem
"

echo "PLANT PERMIT TRUST DEPLOYMENT: PASS"
