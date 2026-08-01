#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temporary_directory="$(mktemp -d "${TMPDIR:-/tmp}/dagdds-manifest-source.XXXXXX")"
trap 'rm -rf -- "$temporary_directory"' EXIT

"$repo_root/scripts/generate-resource-manifest.rb" \
  "$temporary_directory/resource-manifest.json"
cmp \
  "$repo_root/config/manifest/resource-manifest.json" \
  "$temporary_directory/resource-manifest.json"

"$repo_root/scripts/generate-manifest-profile.rb" \
  "$temporary_directory/manifest_profile.h"
cmp \
  "$repo_root/config/manifest/manifest_profile.h" \
  "$temporary_directory/manifest_profile.h"

ruby -rdigest -rjson <<RUBY
root = "$repo_root"
manifest = JSON.parse(File.read(File.join(root, "config/manifest/resource-manifest.json")))
expected = manifest.fetch("source_digests")
actual = {
  "idl_sha256" => Digest::SHA256.file(File.join(root, "schemas/dagdds_types.idl")).hexdigest,
  "resource_map_sha256" => Digest::SHA256.file(File.join(root, "schemas/resource-map.yaml")).hexdigest,
  "operation_map_sha256" => Digest::SHA256.file(File.join(root, "schemas/operation-map.yaml")).hexdigest,
  "xtypes_identifiers_sha256" => Digest::SHA256.file(File.join(root, "schemas/xtypes-identifiers.tsv")).hexdigest
}
abort "ERROR: manifest source digests are stale" unless expected == actual
abort "ERROR: manifest revision must be 2" unless manifest.fetch("manifest_revision") == 2
puts "Manifest source-digest closure: PASS"
RUBY

echo "MANIFEST SOURCE CONSISTENCY: PASS"
