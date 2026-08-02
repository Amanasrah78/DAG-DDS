#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"

abort "usage: #{File.basename($PROGRAM_NAME)} RESULTS_DIRECTORY" unless ARGV.length == 1

root = File.expand_path(ARGV.fetch(0))
input = File.join(root, "raw", "concurrency.csv")
output = File.join(root, "summary", "concurrency.csv")
comparison_output = File.join(root, "summary", "concurrency-comparison.csv")
rows = CSV.read(input, headers: true)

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
  {
    mean: mean,
    p95: percentile(values, 0.95),
    ci95_half_width: t_critical * standard_deviation / Math.sqrt(count)
  }
end

conditions = rows.group_by { |row| [row.fetch("mode"), Integer(row.fetch("clients"))] }
condition_run_values = {}

CSV.open(output, "w") do |csv|
  csv << %w[mode clients runs samples_per_run mean_rtt_ms
            message_p95_rtt_ms run_mean_ci95_ms mean_throughput_ops_s
            throughput_p95_ops_s throughput_ci95_ops_s
            mean_endpoint_admission_ms admission_ci95_ms]

  conditions.sort_by { |(mode, clients), _| [clients, mode] }.each do |(mode, clients), group|
    rtt_rows = group.select { |row| row.fetch("benchmark") == "dds_rtt" }
    batch_rows = group.select { |row| row.fetch("benchmark") == "batch_elapsed" }
    admission_rows = group.select { |row| row.fetch("benchmark") == "endpoint_admission" }
    run_rtt = rtt_rows.group_by { |row| Integer(row.fetch("run")) }
    run_means_ms = run_rtt.values.map do |run_rows|
      run_rows.sum { |row| Float(row.fetch("latency_ns")) }.fdiv(run_rows.length) / 1_000_000.0
    end
    all_rtt_ms = rtt_rows.map { |row| Float(row.fetch("latency_ns")) / 1_000_000.0 }
    throughputs = batch_rows.map do |row|
      Float(row.fetch("total_samples")) * 1_000_000_000.0 /
        Float(row.fetch("latency_ns"))
    end
    run_admission = admission_rows.group_by { |row| Integer(row.fetch("run")) }
    run_admission_means_ms = run_admission.values.map do |run_rows|
      run_rows.sum { |row| Float(row.fetch("latency_ns")) }.fdiv(run_rows.length) /
        1_000_000.0
    end
    rtt_stats = statistics(run_means_ms)
    throughput_stats = statistics(throughputs)
    admission_stats = statistics(run_admission_means_ms)
    samples_per_run = Integer(batch_rows.first.fetch("total_samples"))
    throughput_by_run = batch_rows.to_h do |row|
      [Integer(row.fetch("run")),
       Float(row.fetch("total_samples")) * 1_000_000_000.0 /
         Float(row.fetch("latency_ns"))]
    end
    rtt_by_run = run_rtt.to_h do |run, run_rows|
      [run, run_rows.sum { |row| Float(row.fetch("latency_ns")) }
                    .fdiv(run_rows.length) / 1_000_000.0]
    end
    condition_run_values[[mode, clients]] = {
      rtt: rtt_by_run,
      throughput: throughput_by_run
    }

    csv << [
      mode, clients, run_means_ms.length, samples_per_run,
      rtt_stats.fetch(:mean), percentile(all_rtt_ms, 0.95),
      rtt_stats.fetch(:ci95_half_width), throughput_stats.fetch(:mean),
      throughput_stats.fetch(:p95),
      throughput_stats.fetch(:ci95_half_width),
      admission_stats.fetch(:mean), admission_stats.fetch(:ci95_half_width)
    ]
  end
end

CSV.open(comparison_output, "w") do |csv|
  csv << %w[clients runs baseline_mean_rtt_ms plugin_mean_rtt_ms
            observed_rtt_change_pct paired_rtt_difference_ms
            paired_rtt_difference_ci95_ms baseline_mean_throughput_ops_s
            plugin_mean_throughput_ops_s observed_throughput_change_pct
            paired_throughput_difference_ops_s
            paired_throughput_difference_ci95_ops_s]

  condition_run_values.keys.map(&:last).uniq.sort.each do |clients|
    baseline = condition_run_values.fetch(["baseline", clients])
    plugin = condition_run_values.fetch(["plugin", clients])
    runs = baseline.fetch(:rtt).keys & plugin.fetch(:rtt).keys
    rtt_differences = runs.map do |run|
      plugin.fetch(:rtt).fetch(run) - baseline.fetch(:rtt).fetch(run)
    end
    throughput_differences = runs.map do |run|
      plugin.fetch(:throughput).fetch(run) -
        baseline.fetch(:throughput).fetch(run)
    end
    baseline_rtt = statistics(runs.map { |run| baseline.fetch(:rtt).fetch(run) })
    plugin_rtt = statistics(runs.map { |run| plugin.fetch(:rtt).fetch(run) })
    baseline_throughput = statistics(
      runs.map { |run| baseline.fetch(:throughput).fetch(run) }
    )
    plugin_throughput = statistics(
      runs.map { |run| plugin.fetch(:throughput).fetch(run) }
    )
    rtt_difference = statistics(rtt_differences)
    throughput_difference = statistics(throughput_differences)

    csv << [
      clients, runs.length, baseline_rtt.fetch(:mean),
      plugin_rtt.fetch(:mean),
      100.0 * (plugin_rtt.fetch(:mean) - baseline_rtt.fetch(:mean)) /
        baseline_rtt.fetch(:mean),
      rtt_difference.fetch(:mean),
      rtt_difference.fetch(:ci95_half_width),
      baseline_throughput.fetch(:mean), plugin_throughput.fetch(:mean),
      100.0 * (plugin_throughput.fetch(:mean) -
        baseline_throughput.fetch(:mean)) /
        baseline_throughput.fetch(:mean),
      throughput_difference.fetch(:mean),
      throughput_difference.fetch(:ci95_half_width)
    ]
  end
end

puts output
puts comparison_output
