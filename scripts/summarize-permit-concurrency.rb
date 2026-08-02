#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"

abort "usage: #{File.basename($PROGRAM_NAME)} RESULTS_DIRECTORY" unless ARGV.length == 1

root = File.expand_path(ARGV.fetch(0))
rows = CSV.read(File.join(root, "raw", "permit-concurrency.csv"), headers: true)
output = File.join(root, "summary", "permit-concurrency.csv")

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
  variance = count > 1 ?
    values.sum { |value| (value - mean)**2 }.fdiv(count - 1) : 0.0
  standard_deviation = Math.sqrt(variance)
  t_critical = count >= 30 ? 2.045 : 2.262
  [mean, percentile(values, 0.95),
   t_critical * standard_deviation / Math.sqrt(count)]
end

CSV.open(output, "w") do |csv|
  csv << %w[workers runs samples_per_run mean_verify_ms
            message_p95_verify_ms run_mean_ci95_ms]
  rows.group_by { |row| Integer(row.fetch("clients")) }
      .sort_by(&:first).each do |workers, group|
    by_run = group.group_by { |row| Integer(row.fetch("run")) }
    run_means = by_run.values.map do |run_rows|
      run_rows.sum { |row| Float(row.fetch("latency_ns")) }
              .fdiv(run_rows.length) / 1_000_000.0
    end
    all_ms = group.map { |row| Float(row.fetch("latency_ns")) / 1_000_000.0 }
    mean, _run_p95, ci = statistics(run_means)
    csv << [workers, run_means.length, group.length / run_means.length,
            mean, percentile(all_ms, 0.95), ci]
  end
end

puts output
