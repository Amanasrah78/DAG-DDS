#!/usr/bin/env ruby
# frozen_string_literal: true

require "yaml"
require "cgi"
require "fileutils"

resource_file = ARGV.fetch(0, "schemas/resource-map.yaml")
identity_file = ARGV.fetch(1, "config/security/public/PARTICIPANTS.txt")
output_dir = ARGV.fetch(2, "config/security/permissions")

subjects = {
  "plant" => "CN=dagdds-plant,OU=Plant,O=DAG-DDS,C=JO",
  "vendor" => "CN=dagdds-vendor,OU=Vendor,O=DAG-DDS,C=JO",
  "security" => "CN=dagdds-security,OU=Security,O=DAG-DDS,C=JO"
}.freeze

not_before = "2026-07-30T00:00:00"
not_after = "2028-07-29T00:00:00"

data = YAML.safe_load(File.read(resource_file))
identity_manifest = File.read(identity_file)
domain_id = Integer(data.fetch("domain_id"))
partition = data.fetch("partition")
topics = data.fetch("topics")

abort "wildcards are prohibited" unless data["wildcards_allowed"] == false
abort "invalid partition" if partition.match?(/[*?]/)

subjects.each_value do |subject|
  abort "unverified participant subject: #{subject}" unless identity_manifest.include?("subject=#{subject}")
end

FileUtils.mkdir_p(output_dir)

subjects.each do |role, subject|
  publish_topics = topics
    .select { |topic| topic.fetch("publishers").include?(role) }
    .map { |topic| topic.fetch("name") }

  subscribe_topics = topics
    .select { |topic| topic.fetch("subscribers").include?(role) }
    .map { |topic| topic.fetch("name") }

  all_names = publish_topics + subscribe_topics
  abort "empty permissions for #{role}" if publish_topics.empty? || subscribe_topics.empty?
  abort "wildcard topic for #{role}" if all_names.any? { |name| name.match?(/[*?]/) }

  File.open(File.join(output_dir, "#{role}.xml"), "w", 0o644) do |file|
    file.puts %(<?xml version="1.0" encoding="UTF-8"?>)
    file.puts %(<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance")
    file.puts %(     xsi:noNamespaceSchemaLocation="https://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_permissions.xsd">)
    file.puts %(  <permissions>)
    file.puts %(    <grant name="dagdds_#{role}">)
    file.puts %(      <subject_name>#{CGI.escapeHTML(subject)}</subject_name>)
    file.puts %(      <validity>)
    file.puts %(        <not_before>#{not_before}</not_before>)
    file.puts %(        <not_after>#{not_after}</not_after>)
    file.puts %(      </validity>)
    file.puts %(      <allow_rule>)
    file.puts %(        <domains><id>#{domain_id}</id></domains>)
    file.puts %(        <publish>)
    file.puts %(          <topics>)
    publish_topics.each { |name| file.puts %(            <topic>#{CGI.escapeHTML(name)}</topic>) }
    file.puts %(          </topics>)
    file.puts %(          <partitions><partition>#{CGI.escapeHTML(partition)}</partition></partitions>)
    file.puts %(        </publish>)
    file.puts %(        <subscribe>)
    file.puts %(          <topics>)
    subscribe_topics.each { |name| file.puts %(            <topic>#{CGI.escapeHTML(name)}</topic>) }
    file.puts %(          </topics>)
    file.puts %(          <partitions><partition>#{CGI.escapeHTML(partition)}</partition></partitions>)
    file.puts %(        </subscribe>)
    file.puts %(      </allow_rule>)
    file.puts %(      <default>DENY</default>)
    file.puts %(    </grant>)
    file.puts %(  </permissions>)
    file.puts %(</dds>)
  end

  puts "Generated #{role}: publish=#{publish_topics.length}, subscribe=#{subscribe_topics.length}"
end
