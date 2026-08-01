#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$repo_root/config/manifest/resource-manifest.json"
signed_manifest="$repo_root/config/manifest/resource-manifest.p7s"
remote_input="/tmp/dagdds-resource-manifest-v2.json"
remote_output="/tmp/dagdds-resource-manifest-v2.p7s"

"$repo_root/scripts/check-manifest-sources.sh"
scp "$manifest" "dagdds-security:$remote_input"

ssh -t dagdds-security "
  set -e
  sudo install -o root -g root -m 644 \
    '$remote_input' \
    /var/lib/dagdds/pki/manifest-authority/manifests/unsigned/resource-manifest.json
  sudo openssl cms -sign -binary -nodetach -md sha256 \
    -in /var/lib/dagdds/pki/manifest-authority/manifests/unsigned/resource-manifest.json \
    -signer /var/lib/dagdds/pki/manifest-authority/issued/manifest-signer-cert.pem \
    -inkey /var/lib/dagdds/pki/manifest-authority/private/manifest-signer-key.pem \
    -certfile /var/lib/dagdds/pki/manifest-authority/certs/manifest-ca-cert.pem \
    -outform PEM \
    -out /var/lib/dagdds/pki/manifest-authority/manifests/signed/resource-manifest.p7s
  sudo openssl cms -verify -binary -inform PEM -purpose any \
    -in /var/lib/dagdds/pki/manifest-authority/manifests/signed/resource-manifest.p7s \
    -CAfile /var/lib/dagdds/pki/manifest-authority/certs/manifest-ca-cert.pem \
    -out /tmp/verified-resource-manifest-v2.json
  cmp '$remote_input' /tmp/verified-resource-manifest-v2.json
  sudo install -o root -g root -m 644 \
    /var/lib/dagdds/pki/manifest-authority/manifests/signed/resource-manifest.p7s \
    /etc/dagdds/security/manifest/resource-manifest.p7s
  sudo install -o dagdds -g dagdds -m 644 \
    /var/lib/dagdds/pki/manifest-authority/manifests/signed/resource-manifest.p7s \
    '$remote_output'
  rm -f '$remote_input'
  sudo rm -f /tmp/verified-resource-manifest-v2.json
"

scp "dagdds-security:$remote_output" "$signed_manifest"
ssh dagdds-security "rm -f '$remote_output'"

(
  cd "$repo_root/config/manifest"
  shasum -a 256 resource-manifest.json resource-manifest.p7s > SHA256SUMS
)

"$repo_root/scripts/verify-resource-manifest.sh"
echo "MANIFEST REVISION SIGNING: PASS"
