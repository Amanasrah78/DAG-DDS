#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"

abort "usage: #{File.basename($PROGRAM_NAME)} RESULTS_DIRECTORY" unless ARGV.length == 1

root = File.expand_path(ARGV.fetch(0))
rows = CSV.read(File.join(root, "summary", "saturation.csv"), headers: true)
output = File.join(root, "summary", "saturation.svg")

width = 1200
height = 520
margin = { left: 78.0, right: 28.0, top: 76.0, bottom: 68.0 }
gap = 88.0
panel_width = (width - margin[:left] - margin[:right] - gap) / 2.0
panel_height = height - margin[:top] - margin[:bottom]
rates = rows.map { |row| Float(row.fetch("offered_rate")) }.uniq.sort
max_rate = rates.max
colors = { "baseline" => "#1f4e79", "plugin" => "#c44900" }
labels = { "baseline" => "DDS Security baseline", "plugin" => "DAG-DDS plugin" }

def esc(value)
  value.to_s.gsub("&", "&amp;").gsub("<", "&lt;").gsub(">", "&gt;")
end

def point(value)
  format("%.2f", value)
end

svg = []
svg << %(<?xml version="1.0" encoding="UTF-8"?>)
svg << %(<svg xmlns="http://www.w3.org/2000/svg" width="#{width}" height="#{height}" viewBox="0 0 #{width} #{height}">)
svg << %(<rect width="100%" height="100%" fill="white"/>)
svg << %(<style>text{font-family:Helvetica,Arial,sans-serif;fill:#111}.axis{stroke:#111;stroke-width:1.5}.grid{stroke:#d7d7d7;stroke-width:1}.series{fill:none;stroke-width:3}.point{stroke:white;stroke-width:1.2}.ci{stroke-width:1.5}.ideal{stroke:#777;stroke-width:1.5;stroke-dasharray:7 6}</style>)

panels = [
  { title: "(a) Delivered throughput", y_field: "mean_delivered_ops_s",
    ci_field: "ci95_delivered_ops_s", y_max: max_rate, y_label: "Delivered operations/s" },
  { title: "(b) Completion by drain deadline", y_field: "mean_completion_pct",
    ci_field: "ci95_completion_pct", y_max: 100.0, y_label: "Completed requests (%)" }
]

panels.each_with_index do |panel, panel_index|
  x0 = margin[:left] + panel_index * (panel_width + gap)
  y0 = margin[:top]
  x_scale = ->(value) { x0 + value / max_rate * panel_width }
  y_scale = ->(value) { y0 + panel_height - value / panel[:y_max] * panel_height }

  0.upto(5) do |tick|
    value = panel[:y_max] * tick / 5.0
    y = y_scale.call(value)
    svg << %(<line class="grid" x1="#{point(x0)}" y1="#{point(y)}" x2="#{point(x0 + panel_width)}" y2="#{point(y)}"/>)
    label = panel_index.zero? ? format("%.0f", value) : format("%.0f", value)
    svg << %(<text x="#{point(x0 - 10)}" y="#{point(y + 5)}" text-anchor="end" font-size="15">#{label}</text>)
  end
  rates.each do |rate|
    x = x_scale.call(rate)
    svg << %(<line class="grid" x1="#{point(x)}" y1="#{point(y0)}" x2="#{point(x)}" y2="#{point(y0 + panel_height)}"/>)
    svg << %(<text x="#{point(x)}" y="#{point(y0 + panel_height + 24)}" text-anchor="middle" font-size="14">#{format("%.1f", rate / 1000.0)}k</text>)
  end
  svg << %(<line class="axis" x1="#{point(x0)}" y1="#{point(y0 + panel_height)}" x2="#{point(x0 + panel_width)}" y2="#{point(y0 + panel_height)}"/>)
  svg << %(<line class="axis" x1="#{point(x0)}" y1="#{point(y0)}" x2="#{point(x0)}" y2="#{point(y0 + panel_height)}"/>)
  svg << %(<text x="#{point(x0 + panel_width / 2)}" y="#{point(y0 - 18)}" text-anchor="middle" font-size="19" font-weight="bold">#{esc(panel[:title])}</text>)
  svg << %(<text x="#{point(x0 + panel_width / 2)}" y="#{height - 17}" text-anchor="middle" font-size="16">Offered operations/s</text>)
  svg << %(<text transform="translate(#{point(x0 - 58)} #{point(y0 + panel_height / 2)}) rotate(-90)" text-anchor="middle" font-size="16">#{esc(panel[:y_label])}</text>)

  if panel_index.zero?
    svg << %(<line class="ideal" x1="#{point(x_scale.call(0))}" y1="#{point(y_scale.call(0))}" x2="#{point(x_scale.call(max_rate))}" y2="#{point(y_scale.call(max_rate))}"/>)
  else
    svg << %(<line class="ideal" x1="#{point(x_scale.call(0))}" y1="#{point(y_scale.call(95))}" x2="#{point(x_scale.call(max_rate))}" y2="#{point(y_scale.call(95))}"/>)
  end

  %w[baseline plugin].each do |mode|
    mode_rows = rows.select { |row| row.fetch("mode") == mode }
                    .sort_by { |row| Float(row.fetch("offered_rate")) }
    coordinates = mode_rows.map do |row|
      [x_scale.call(Float(row.fetch("offered_rate"))),
       y_scale.call(Float(row.fetch(panel[:y_field])))]
    end
    svg << %(<polyline class="series" stroke="#{colors.fetch(mode)}" points="#{coordinates.map { |x, y| "#{point(x)},#{point(y)}" }.join(" ")}"/>)
    mode_rows.zip(coordinates).each do |row, (x, y)|
      mean = Float(row.fetch(panel[:y_field]))
      ci = Float(row.fetch(panel[:ci_field]))
      low = [[mean - ci, 0.0].max, panel[:y_max]].min
      high = [[mean + ci, 0.0].max, panel[:y_max]].min
      svg << %(<line class="ci" stroke="#{colors.fetch(mode)}" x1="#{point(x)}" y1="#{point(y_scale.call(low))}" x2="#{point(x)}" y2="#{point(y_scale.call(high))}"/>)
      svg << %(<circle class="point" fill="#{colors.fetch(mode)}" cx="#{point(x)}" cy="#{point(y)}" r="4.5"/>)
    end
  end
end

legend_x = width / 2.0 - 245
%w[baseline plugin].each_with_index do |mode, index|
  x = legend_x + index * 260
  svg << %(<line class="series" stroke="#{colors.fetch(mode)}" x1="#{x}" y1="19" x2="#{x + 34}" y2="19"/>)
  svg << %(<circle class="point" fill="#{colors.fetch(mode)}" cx="#{x + 17}" cy="19" r="4.5"/>)
  svg << %(<text x="#{x + 43}" y="24" font-size="15">#{esc(labels.fetch(mode))}</text>)
end
svg << %(</svg>)

File.write(output, svg.join("\n") + "\n")
puts output
