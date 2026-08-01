#!/usr/bin/env bash
set -euo pipefail

authority_root="/var/lib/dagdds/pki/manifest-authority"
runtime_root="/etc/dagdds/security/permit"
permit_root="/var/lib/dagdds/permits/issued"
private_key="$authority_root/private/permit-signer-key.pem"
request="$authority_root/csr/permit-signer.csr"
certificate="$authority_root/issued/permit-signer-cert.pem"
ca_key="$authority_root/private/manifest-ca-key.pem"
ca_certificate="$authority_root/certs/manifest-ca-cert.pem"
openssl_configuration="$authority_root/openssl.cnf"
public_copy="/tmp/permit-signer-cert.pem"
provisioned=false

cleanup()
{
  if [[ "$provisioned" != "true" ]]; then
    rm -f -- "$private_key" "$request" "$certificate"
  fi
}

trap cleanup EXIT

if [[ "$(hostnamectl --static)" != "dagdds-security" ]]; then
  echo "ERROR: this script must run on dagdds-security" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run this script through sudo" >&2
  exit 1
fi

for required_file in \
  "$ca_key" \
  "$ca_certificate" \
  "$openssl_configuration"
do
  if [[ ! -f "$required_file" ]]; then
    echo "ERROR: missing $required_file" >&2
    exit 1
  fi
done

if [[ -e "$private_key" ||
      -e "$request" ||
      -e "$certificate" ]]; then
  echo "ERROR: Permit Signer material already exists; refusing to overwrite" >&2
  exit 1
fi

openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 \
  -out "$private_key"
chmod 600 "$private_key"

openssl pkey \
  -in "$private_key" \
  -check \
  -noout

openssl req \
  -new \
  -sha256 \
  -key "$private_key" \
  -subj "/C=JO/O=DAG-DDS/OU=Permit Authority/CN=DAG-DDS Permit Signer" \
  -out "$request"
chmod 644 "$request"

openssl req \
  -in "$request" \
  -verify \
  -noout

openssl x509 \
  -req \
  -sha256 \
  -days 1825 \
  -in "$request" \
  -CA "$ca_certificate" \
  -CAkey "$ca_key" \
  -CAcreateserial \
  -extfile "$openssl_configuration" \
  -extensions manifest_signer_extensions \
  -out "$certificate"
chmod 644 "$certificate"

openssl verify \
  -CAfile "$ca_certificate" \
  "$certificate"

install -d -o root -g root -m 755 "$runtime_root"
install -d -o dagdds -g dagdds -m 700 "$permit_root"
install -o dagdds -g dagdds -m 600 \
  "$private_key" \
  "$runtime_root/permit-signer-key.pem"
install -o root -g root -m 644 \
  "$certificate" \
  "$runtime_root/permit-signer-cert.pem"
install -o root -g root -m 644 \
  "$ca_certificate" \
  "$runtime_root/manifest-ca-cert.pem"
install -o dagdds -g dagdds -m 644 \
  "$certificate" \
  "$public_copy"

openssl x509 \
  -in "$certificate" \
  -noout \
  -subject \
  -issuer \
  -serial \
  -dates \
  -fingerprint \
  -sha256

stat -c '%a %U:%G %n' \
  "$runtime_root/permit-signer-key.pem" \
  "$runtime_root/permit-signer-cert.pem" \
  "$runtime_root/manifest-ca-cert.pem" \
  "$permit_root"

provisioned=true
echo "PERMIT SIGNER PROVISIONING: PASS"
echo "Public certificate ready at $public_copy"
