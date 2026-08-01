#!/usr/bin/env bash
set -euo pipefail

repo_root="$(
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  pwd
)"

manifest_dir="$repo_root/config/manifest"
public_dir="$repo_root/config/security/public"
temporary_dir="$(mktemp -d "${TMPDIR:-/tmp}/dagdds-manifest.XXXXXX")"

trap 'rm -rf -- "$temporary_dir"' EXIT

openssl verify \
  -CAfile "$public_dir/manifest-ca-cert.pem" \
  "$public_dir/manifest-signer-cert.pem"

openssl cms \
  -verify \
  -binary \
  -inform PEM \
  -purpose any \
  -in "$manifest_dir/resource-manifest.p7s" \
  -CAfile "$public_dir/manifest-ca-cert.pem" \
  -signer "$temporary_dir/cms-signer.pem" \
  -out "$temporary_dir/verified-manifest.json"

cmp \
  "$manifest_dir/resource-manifest.json" \
  "$temporary_dir/verified-manifest.json"

openssl x509 \
  -in "$public_dir/manifest-signer-cert.pem" \
  -outform DER \
  -out "$temporary_dir/expected-signer.der"

openssl x509 \
  -in "$temporary_dir/cms-signer.pem" \
  -outform DER \
  -out "$temporary_dir/actual-signer.der"

cmp \
  "$temporary_dir/expected-signer.der" \
  "$temporary_dir/actual-signer.der"

"$repo_root/scripts/generate-resource-manifest.rb" \
  "$temporary_dir/regenerated-manifest.json"

cmp \
  "$manifest_dir/resource-manifest.json" \
  "$temporary_dir/regenerated-manifest.json"

(
  cd "$manifest_dir"
  shasum -a 256 -c SHA256SUMS
)

ruby -rjson -rtime <<RUBY
manifest = JSON.parse(
  File.read("$manifest_dir/resource-manifest.json")
)

abort "ERROR: unexpected manifest format" unless
  manifest.fetch("format") == "dagdds-resource-manifest"

abort "ERROR: unexpected manifest version" unless
  manifest.fetch("version") == 1

abort "ERROR: unexpected manifest revision" unless
  manifest.fetch("manifest_revision") == 2

abort "ERROR: manifest is not default deny" unless
  manifest.fetch("default") == "DENY"

abort "ERROR: manifest permits wildcards" unless
  manifest.dig("dds", "wildcards_allowed") == false

not_before = Time.iso8601(
  manifest.fetch("validity").fetch("not_before")
)
not_after = Time.iso8601(
  manifest.fetch("validity").fetch("not_after")
)
now = Time.now.utc

abort "ERROR: manifest is not yet valid" if now < not_before
abort "ERROR: manifest has expired" unless now < not_after

puts "Manifest validity: PASS"
puts "Manifest ID: #{manifest.fetch("manifest_id")}"
puts "Graph epoch: #{manifest.fetch("graph_epoch")}"
RUBY

echo "SIGNED RESOURCE MANIFEST: PASS"
