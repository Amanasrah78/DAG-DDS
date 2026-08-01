#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"

abort "usage: #{File.basename($PROGRAM_NAME)} RESULTS_DIRECTORY" unless ARGV.length == 1

root = File.expand_path(ARGV.fetch(0))
raw = File.join(root, "raw")
summary = File.join(root, "summary")
Dir.mkdir(summary) unless Dir.exist?(summary)

def percentile(values, probability)
  sorted = values.sort
  rank = (sorted.length - 1) * probability
  lower = sorted[rank.floor]
  upper = sorted[rank.ceil]
  lower + (upper - lower) * (rank - rank.floor)
end

def statistics(values)
  count = values.length
  mean = values.sum.fdiv(count)
  variance = count > 1 ? values.sum { |value| (value - mean)**2 }.fdiv(count - 1) : 0.0
  standard_deviation = Math.sqrt(variance)
  t_critical = count >= 30 ? 2.045 : 2.262
  {
    count: count,
    mean: mean,
    median: percentile(values, 0.5),
    standard_deviation: standard_deviation,
    p95: percentile(values, 0.95),
    ci95_half_width: t_critical * standard_deviation / Math.sqrt(count)
  }
end

def summarize(input, output, group_fields, value_field)
  rows = CSV.read(input, headers: true)
  groups = rows.group_by { |row| group_fields.map { |field| row.fetch(field) } }
  CSV.open(output, "w") do |csv|
    csv << group_fields + %w[n mean median standard_deviation p95 ci95_half_width]
    groups.sort_by { |key, _| key }.each do |key, group|
      stats = statistics(group.map { |row| Float(row.fetch(value_field)) })
      csv << key + stats.values
    end
  end
end

summarize(
  File.join(raw, "graph.csv"),
  File.join(summary, "graph.csv"),
  %w[benchmark parameter],
  "latency_ns"
)

availability_input = File.join(raw, "availability.csv")
if File.exist?(availability_input)
  availability_rows = CSV.read(availability_input, headers: true)
  CSV.open(File.join(summary, "availability.csv"), "w") do |csv|
    csv << %w[model alternatives revoked_paths cases authorized
              availability_fraction false_denials false_denial_fraction]
    availability_rows.each do |row|
      cases = Integer(row.fetch("cases"))
      authorized = Integer(row.fetch("authorized"))
      false_denials = Integer(row.fetch("false_denials"))
      csv << [
        row.fetch("model"), row.fetch("alternatives"),
        row.fetch("revoked_paths"), cases, authorized,
        authorized.fdiv(cases), false_denials,
        false_denials.fdiv(cases)
      ]
    end
  end
end

optional_summaries = [
  ["permit.csv", "permit.csv", ["benchmark"], "latency_ns"],
  ["dds.csv", "dds.csv", %w[benchmark mode], "latency_ns"],
  ["resources.csv", "resources_elapsed.csv", %w[mode role], "elapsed_s"],
  ["resources.csv", "resources_rss.csv", %w[mode role], "max_rss_kib"],
  ["revocation.csv", "revocation.csv", [], "convergence_ns"]
]
optional_summaries.each do |input_name, output_name, groups, value|
  input = File.join(raw, input_name)
  next unless File.exist?(input)

  summarize(input, File.join(summary, output_name), groups, value)
end

matrix = [
  ["OR alternative support", "pass", "delegation_graph unit test", "Inclusion-minimal alternatives retained"],
  ["AND join", "pass", "delegation_graph unit test", "Every predecessor required"],
  ["Missing predecessor or branch", "pass", "delegation_graph unit test", "Fail-closed rejection"],
  ["Manifest signature and exact signer", "pass", "manifest_verifier unit test", "CMS chain and signer checked"],
  ["Manifest digest, binding, epoch, and validity", "pass", "manifest_verifier unit test", "Exact configured binding only"],
  ["Permit signature, binding, fingerprint, partition, and time", "pass", "permit_issuer unit test", "Exact claim equality"],
  ["Authenticated participant substitution", "pass", "three-VM integration test", "Remote DDS identity fingerprint mismatch denied"],
  ["Permit replay", "pass", "three-VM integration test", "Second request identifier rejected"],
  ["Incremental revocation repair", "pass", "three-VM integration test and benchmark", "One affected binding recomputed"],
  ["Final-support revocation", "pass", "three-VM integration test", "Authorization and control command denied"],
  ["Scope, context, and depth attenuation", "not_evaluated", "not implemented", "Grant format does not encode these constraints"],
  ["Guarded per-instance enforcement", "not_evaluated", "not implemented", "Access-control hook operates at DDS endpoint/topic level"],
  ["Independent runtime XTypes substitution rejection", "not_evaluated", "not implemented as a plugin check", "Signed manifest binds identifiers, but endpoint plugin does not compare runtime TypeIdentifier"],
  ["Byzantine or compromised authority", "out_of_scope", "trust assumption", "Manifest and permit signing authorities are trusted"]
]

CSV.open(File.join(summary, "security_matrix.csv"), "w") do |csv|
  csv << %w[case status evidence limitation]
  matrix.each { |row| csv << row }
end

puts summary
