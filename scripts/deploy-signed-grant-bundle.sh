#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
signed_bundle="$repo_root/config/grants/grant-bundle.p7s"
unsigned_bundle="$repo_root/config/grants/grant-bundle.txt"
authority_ca="$repo_root/config/security/public/manifest-ca-cert.pem"
expected_signer="$repo_root/config/security/public/permit-signer-cert.pem"
temporary_directory="$(mktemp -d)"

trap 'rm -rf -- "$temporary_directory"' EXIT

openssl cms -verify -binary -inform SMIME \
  -in "$signed_bundle" \
  -CAfile "$authority_ca" \
  -purpose any \
  -signer "$temporary_directory/actual-signer.pem" \
  -out "$temporary_directory/verified-bundle.txt"

cmp "$unsigned_bundle" "$temporary_directory/verified-bundle.txt"

actual_fingerprint="$(openssl x509 -in "$temporary_directory/actual-signer.pem" \
  -noout -fingerprint -sha256)"
expected_fingerprint="$(openssl x509 -in "$expected_signer" \
  -noout -fingerprint -sha256)"

if [[ "$actual_fingerprint" != "$expected_fingerprint" ]]; then
  echo "ERROR: signed grant bundle uses an unexpected signer" >&2
  exit 1
fi

scp "$signed_bundle" dagdds-security:/tmp/dagdds-grant-bundle.p7s

ssh -t dagdds-security '
set -e
sudo install -d -o root -g root -m 755 \
  /etc/dagdds/security/grants
sudo install -o root -g root -m 644 \
  /tmp/dagdds-grant-bundle.p7s \
  /etc/dagdds/security/grants/grant-bundle.p7s
rm -f /tmp/dagdds-grant-bundle.p7s
stat -c "%a %U:%G %n" \
  /etc/dagdds/security/grants/grant-bundle.p7s
'

echo "SIGNED GRANT BUNDLE DEPLOYMENT: PASS"
