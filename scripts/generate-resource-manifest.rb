#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "time"
require "yaml"

ROOT = File.expand_path("..", __dir__)

resource_map_path = File.join(ROOT, "schemas/resource-map.yaml")
operation_map_path = File.join(ROOT, "schemas/operation-map.yaml")
identifiers_path = File.join(ROOT, "schemas/xtypes-identifiers.tsv")
idl_path = File.join(ROOT, "schemas/dagdds_types.idl")
requested_output = ARGV[0] || File.join(
  ROOT, "config/manifest/resource-manifest.json"
)
output_path = File.expand_path(requested_output)

load_yaml = lambda do |path|
  YAML.safe_load(File.read(path))
end

resources = load_yaml.call(resource_map_path)
operations = load_yaml.call(operation_map_path)

unless resources.fetch("asset_id") == operations.fetch("asset_id") &&
       resources.fetch("domain_id") == operations.fetch("domain_id") &&
       resources.fetch("partition") == operations.fetch("partition")
  abort "ERROR: resource and operation maps disagree"
end

identifier_lines = File.readlines(
  identifiers_path, chomp: true
)

expected_header =
  "type_name\tminimal_type_id\tcomplete_type_id"

unless identifier_lines.shift == expected_header
  abort "ERROR: unexpected XTypes identifier header"
end

identifiers = identifier_lines.to_h do |line|
  type_name, minimal, complete = line.split("\t", -1)

  minimal_match =
    /\A\[MINIMAL ([0-9a-f]{28})\]\z/.match(minimal)
  complete_match =
    /\A\[COMPLETE ([0-9a-f]{28})\]\z/.match(complete)

  unless type_name && minimal_match && complete_match
    abort "ERROR: invalid XTypes identifier record: #{line}"
  end

  [
    type_name,
    {
      "minimal" => minimal_match[1],
      "complete" => complete_match[1]
    }
  ]
end

topics = resources.fetch("topics").to_h do |topic|
  [topic.fetch("name"), topic]
end

authorizations =
  operations.fetch("authorizations")
            .sort_by { |entry|
              [entry.fetch("subject"), entry.fetch("operation")]
            }
            .map do |entry|
    subject = entry.fetch("subject")
    role = subject.sub(/\Adagdds-/, "")

    bindings =
      entry.fetch("resources")
           .sort_by { |binding|
             [binding.fetch("direction"), binding.fetch("topic")]
           }
           .map do |binding|
        direction = binding.fetch("direction")
        topic = topics.fetch(binding.fetch("topic"))
        type_name = topic.fetch("type")
        type_ids = identifiers.fetch(type_name)

        authorized =
          case direction
          when "publish"
            topic.fetch("publishers").include?(role)
          when "subscribe"
            topic.fetch("subscribers").include?(role)
          else
            false
          end

        unless authorized
          abort "ERROR: unauthorized resource binding for #{subject}"
        end

        {
          "direction" => direction,
          "topic" => topic.fetch("name"),
          "type_name" => type_name,
          "key_field" => topic.fetch("key_field"),
          "key_value" => resources.fetch("asset_id"),
          "minimal_type_identifier" => {
            "kind" => "MINIMAL",
            "equivalence_hash" => type_ids.fetch("minimal")
          },
          "complete_type_identifier" => {
            "kind" => "COMPLETE",
            "equivalence_hash" => type_ids.fetch("complete")
          }
        }
      end

    {
      "subject" => subject,
      "operation" => entry.fetch("operation"),
      "resources" => bindings
    }
  end

metadata = operations.fetch("manifest")
not_before = Time.iso8601(metadata.fetch("not_before"))
not_after = Time.iso8601(metadata.fetch("not_after"))

unless not_before < not_after
  abort "ERROR: invalid manifest validity interval"
end

manifest = {
  "format" => "dagdds-resource-manifest",
  "version" => 1,
  "manifest_id" => metadata.fetch("id"),
  "manifest_revision" => metadata.fetch("revision"),
  "graph_epoch" => metadata.fetch("graph_epoch"),
  "validity" => {
    "not_before" => metadata.fetch("not_before"),
    "not_after" => metadata.fetch("not_after")
  },
  "default" => operations.fetch("default").upcase,
  "asset" => {
    "id" => resources.fetch("asset_id"),
    "key_field" => "asset_id"
  },
  "dds" => {
    "domain_id" => resources.fetch("domain_id"),
    "partition" => resources.fetch("partition"),
    "wildcards_allowed" =>
      resources.fetch("wildcards_allowed")
  },
  "source_digests" => {
    "idl_sha256" => Digest::SHA256.file(idl_path).hexdigest,
    "resource_map_sha256" =>
      Digest::SHA256.file(resource_map_path).hexdigest,
    "operation_map_sha256" =>
      Digest::SHA256.file(operation_map_path).hexdigest,
    "xtypes_identifiers_sha256" =>
      Digest::SHA256.file(identifiers_path).hexdigest
  },
  "authorizations" => authorizations
}

FileUtils.mkdir_p(File.dirname(output_path))
File.binwrite(output_path, JSON.generate(manifest) + "\n")

puts "Generated #{output_path}"
puts "Manifest ID: #{manifest.fetch("manifest_id")}"
puts "Authorizations: #{authorizations.length}"
puts "Resources: #{authorizations.sum {
  |entry| entry.fetch("resources").length
}}"
puts "SHA-256: #{Digest::SHA256.file(output_path).hexdigest}"
