#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"

abort "usage: #{File.basename($PROGRAM_NAME)} RESULTS_DIRECTORY" unless ARGV.length == 1

root = File.expand_path(ARGV.fetch(0))
rows = CSV.read(File.join(root, "raw", "saturation.csv"), headers: true)
summary_output = File.join(root, "summary", "saturation.csv")
comparison_output = File.join(root, "summary", "saturation-comparison.csv")
knee_output = File.join(root, "summary", "saturation-knee.csv")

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
  deviation = Math.sqrt(variance)
  t_critical = count >= 30 ? 2.045 : 2.262
  [mean, t_critical * deviation / Math.sqrt(count)]
end

numeric_fields = %w[delivered_ops_s completion_pct mean_rtt_ms p95_rtt_ms
                    p99_rtt_ms deadline_misses undispatched mean_write_us
                    p95_write_us mean_lag_us p95_lag_us max_outstanding
                    admission_ms]

groups = rows.group_by do |row|
  [row.fetch("mode"), Integer(row.fetch("offered_rate"))]
end

CSV.open(summary_output, "w") do |csv|
  header = %w[mode offered_rate runs]
  numeric_fields.each { |field| header.concat(["mean_#{field}", "ci95_#{field}"]) }
  csv << header
  groups.sort_by { |(mode, rate), _| [rate, mode] }.each do |(mode, rate), group|
    output = [mode, rate, group.length]
    numeric_fields.each do |field|
      mean, ci = statistics(group.map { |row| Float(row.fetch(field)) })
      output.concat([mean, ci])
    end
    csv << output
  end
end

CSV.open(comparison_output, "w") do |csv|
  csv << %w[offered_rate runs baseline_delivered_ops_s plugin_delivered_ops_s
            paired_delivered_difference_ops_s paired_delivered_ci95_ops_s
            baseline_p95_rtt_ms plugin_p95_rtt_ms paired_p95_difference_ms
            paired_p95_ci95_ms]
  groups.keys.map(&:last).uniq.sort.each do |rate|
    baseline = groups.fetch(["baseline", rate]).to_h { |row| [Integer(row.fetch("run")), row] }
    plugin = groups.fetch(["plugin", rate]).to_h { |row| [Integer(row.fetch("run")), row] }
    runs = baseline.keys & plugin.keys
    delivered_differences = runs.map do |run|
      Float(plugin.fetch(run).fetch("delivered_ops_s")) -
        Float(baseline.fetch(run).fetch("delivered_ops_s"))
    end
    p95_differences = runs.map do |run|
      Float(plugin.fetch(run).fetch("p95_rtt_ms")) -
        Float(baseline.fetch(run).fetch("p95_rtt_ms"))
    end
    delivered_mean, delivered_ci = statistics(delivered_differences)
    p95_mean, p95_ci = statistics(p95_differences)
    baseline_delivered, = statistics(runs.map { |run| Float(baseline.fetch(run).fetch("delivered_ops_s")) })
    plugin_delivered, = statistics(runs.map { |run| Float(plugin.fetch(run).fetch("delivered_ops_s")) })
    baseline_p95, = statistics(runs.map { |run| Float(baseline.fetch(run).fetch("p95_rtt_ms")) })
    plugin_p95, = statistics(runs.map { |run| Float(plugin.fetch(run).fetch("p95_rtt_ms")) })
    csv << [rate, runs.length, baseline_delivered, plugin_delivered,
            delivered_mean, delivered_ci, baseline_p95, plugin_p95,
            p95_mean, p95_ci]
  end
end

def solve_two_parameter(x1, x2, y)
  a11 = x1.sum { |value| value * value }
  a12 = x1.zip(x2).sum { |left, right| left * right }
  a22 = x2.sum { |value| value * value }
  b1 = x1.zip(y).sum { |left, right| left * right }
  b2 = x2.zip(y).sum { |left, right| left * right }
  determinant = a11 * a22 - a12 * a12
  return [0.0, 0.0] if determinant.abs < 1.0e-12
  [(b1 * a22 - b2 * a12) / determinant,
   (a11 * b2 - a12 * b1) / determinant]
end

def fit_knee(points)
  minimum = points.map(&:first).min
  maximum = points.map(&:first).max
  resolution = [(maximum - minimum) / 200, 1].max
  x = points.map { |rate, _| rate.to_f }
  y = points.map { |_, throughput| throughput.to_f }
  best = nil
  candidates = (minimum + resolution...maximum).step(resolution).to_a
  candidates << maximum - 1 if candidates.empty?
  candidates.each do |knee|
    hinge = x.map { |rate| [rate - knee, 0.0].max }
    pre_slope, slope_change = solve_two_parameter(x, hinge, y)
    predictions = x.zip(hinge).map do |rate, excess|
      pre_slope * rate + slope_change * excess
    end
    sse = predictions.zip(y).sum { |predicted, observed| (predicted - observed)**2 }
    candidate = [sse, knee.to_f, pre_slope, pre_slope + slope_change]
    best = candidate if best.nil? || candidate.first < best.first
  end
  { knee: best[1], pre_slope: best[2], post_slope: best[3] }
end

by_mode_run = rows.group_by { |row| [row.fetch("mode"), Integer(row.fetch("run"))] }
modes = %w[baseline plugin]
fits = {}
modes.each do |mode|
  points = groups.select { |(group_mode, _), _| group_mode == mode }
                 .map do |(_, rate), group|
    [rate, group.sum { |row| Float(row.fetch("delivered_ops_s")) }.fdiv(group.length)]
  end.sort
  fits[mode] = fit_knee(points)
end

random = Random.new(20_260_805)
runs = rows.map { |row| Integer(row.fetch("run")) }.uniq.sort
bootstrap = Hash.new { |hash, key| hash[key] = [] }
2000.times do
  sampled = Array.new(runs.length) { runs.fetch(random.rand(runs.length)) }
  mode_knees = {}
  modes.each do |mode|
    rates = groups.keys.select { |group_mode, _| group_mode == mode }.map(&:last).sort
    points = rates.map do |rate|
      values = sampled.map do |run|
        row = by_mode_run.fetch([mode, run]).find do |candidate|
          Integer(candidate.fetch("offered_rate")) == rate
        end
        Float(row.fetch("delivered_ops_s"))
      end
      [rate, values.sum.fdiv(values.length)]
    end
    mode_knees[mode] = fit_knee(points).fetch(:knee)
    bootstrap[mode] << mode_knees.fetch(mode)
  end
  bootstrap["difference"] << mode_knees.fetch("plugin") - mode_knees.fetch("baseline")
end

CSV.open(knee_output, "w") do |csv|
  csv << %w[mode estimated_knee_ops_s bootstrap_ci95_low bootstrap_ci95_high
            pre_knee_slope post_knee_slope]
  modes.each do |mode|
    csv << [mode, fits.fetch(mode).fetch(:knee),
            percentile(bootstrap.fetch(mode), 0.025),
            percentile(bootstrap.fetch(mode), 0.975),
            fits.fetch(mode).fetch(:pre_slope),
            fits.fetch(mode).fetch(:post_slope)]
  end
  difference = fits.fetch("plugin").fetch(:knee) - fits.fetch("baseline").fetch(:knee)
  csv << ["plugin_minus_baseline", difference,
          percentile(bootstrap.fetch("difference"), 0.025),
          percentile(bootstrap.fetch("difference"), 0.975), "", ""]
end

puts summary_output
puts comparison_output
puts knee_output
