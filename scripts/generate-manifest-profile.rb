#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "json"
require "time"

root = File.expand_path("..", __dir__)
manifest_path = File.join(root, "config/manifest/resource-manifest.json")
output_path = ARGV[0] ||
  File.join(root, "config/manifest/manifest_profile.h")
manifest = JSON.parse(File.read(manifest_path))

not_before = Time.iso8601(manifest.dig("validity", "not_before")).to_i
not_after = Time.iso8601(manifest.dig("validity", "not_after")).to_i
digest = Digest::SHA256.file(manifest_path).hexdigest

content = <<~HEADER
  #ifndef DAGDDS_MANIFEST_PROFILE_H
  #define DAGDDS_MANIFEST_PROFILE_H

  #include <stdint.h>

  #define DAGDDS_MANIFEST_EXPECTED_DIGEST "#{digest}"
  #define DAGDDS_MANIFEST_ID "#{manifest.fetch("manifest_id")}"
  #define DAGDDS_MANIFEST_REVISION UINT64_C(#{manifest.fetch("manifest_revision")})
  #define DAGDDS_MANIFEST_ASSET_ID "#{manifest.dig("asset", "id")}"
  #define DAGDDS_MANIFEST_GRAPH_EPOCH UINT64_C(#{manifest.fetch("graph_epoch")})
  #define DAGDDS_MANIFEST_NOT_BEFORE INT64_C(#{not_before})
  #define DAGDDS_MANIFEST_NOT_AFTER INT64_C(#{not_after})

  #endif
HEADER

File.binwrite(output_path, content)
puts "Generated #{output_path}"
puts "Manifest digest: #{digest}"
