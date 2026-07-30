#!/usr/bin/env ruby
# frozen_string_literal: true

require "yaml"
require "cgi"

resource_file = ARGV.fetch(0, "schemas/resource-map.yaml")
output_file = ARGV.fetch(1, "config/security/governance.xml")

data = YAML.safe_load(File.read(resource_file))
domain_id = Integer(data.fetch("domain_id"))
topics = data.fetch("topics").map { |topic| topic.fetch("name") }

abort "wildcards are prohibited" unless data["wildcards_allowed"] == false
abort "duplicate topic name" unless topics.uniq.length == topics.length
abort "invalid topic name" unless topics.all? { |name| name.match?(/\A[A-Za-z][A-Za-z0-9_]*\z/) }

File.open(output_file, "w", 0o644) do |file|
  file.puts %(<?xml version="1.0" encoding="UTF-8"?>)
  file.puts %(<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance")
  file.puts %(     xsi:noNamespaceSchemaLocation="https://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_governance.xsd">)
  file.puts %(  <domain_access_rules>)
  file.puts %(    <domain_rule>)
  file.puts %(      <domains><id>#{domain_id}</id></domains>)
  file.puts %(      <allow_unauthenticated_participants>false</allow_unauthenticated_participants>)
  file.puts %(      <enable_join_access_control>true</enable_join_access_control>)
  file.puts %(      <discovery_protection_kind>SIGN</discovery_protection_kind>)
  file.puts %(      <liveliness_protection_kind>SIGN</liveliness_protection_kind>)
  file.puts %(      <rtps_protection_kind>SIGN</rtps_protection_kind>)
  file.puts %(      <topic_access_rules>)

  topics.each do |topic|
    name = CGI.escapeHTML(topic)
    file.puts %(        <topic_rule>)
    file.puts %(          <topic_expression>#{name}</topic_expression>)
    file.puts %(          <enable_discovery_protection>true</enable_discovery_protection>)
    file.puts %(          <enable_liveliness_protection>true</enable_liveliness_protection>)
    file.puts %(          <enable_read_access_control>true</enable_read_access_control>)
    file.puts %(          <enable_write_access_control>true</enable_write_access_control>)
    file.puts %(          <metadata_protection_kind>SIGN</metadata_protection_kind>)
    file.puts %(          <data_protection_kind>ENCRYPT</data_protection_kind>)
    file.puts %(        </topic_rule>)
  end

  file.puts %(      </topic_access_rules>)
  file.puts %(    </domain_rule>)
  file.puts %(  </domain_access_rules>)
  file.puts %(</dds>)
end

puts "Generated #{output_file} with #{topics.length} exact topic rules"
