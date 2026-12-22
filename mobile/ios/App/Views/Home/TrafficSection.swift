import Charts
import SwiftUI

struct TrafficSection: View {
    let status: TunnelStatus?
    let samples: [VPNController.RateSample]
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12))
            : AnyLayout(HStackLayout(alignment: .top))
        Section("Traffic") {
            // The two figures double as the chart's legend.
            layout {
                figure("Download", symbol: "arrow.down", tint: Theme.download,
                       total: status?.downBytes, rate: samples.last?.down)
                figure("Upload", symbol: "arrow.up", tint: Theme.upload,
                       total: status?.upBytes, rate: samples.last?.up)
            }
            .listRowSeparator(.hidden)
            RateChart(samples: samples)
        }
    }

    private func figure(_ title: LocalizedStringKey, symbol: String, tint: Color, total: UInt64?, rate: Double?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                Image(systemName: symbol).foregroundStyle(tint).bold().accessibilityHidden(true)
                Text(title)
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            Text((rate ?? 0).rateText).font(.title3.weight(.semibold))
            Text("Total \(Double(total ?? 0).byteText)").font(.footnote).foregroundStyle(.secondary)
        }
        .monospacedDigit()
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

private struct RateChart: View {
    let samples: [VPNController.RateSample]
    @State private var selectedID: Int?

    private static let window = 60

    var body: some View {
        let last = samples.last?.id ?? 0
        let peak = samples.reduce(0) { max($0, $1.up, $1.down) }
        let top = Self.axisTop(peak)
        Chart {
            ForEach(samples) { sample in
                series(sample.id, sample.down, name: "down", tint: Theme.download)
                series(sample.id, sample.up, name: "up", tint: Theme.upload)
            }
            if let selected {
                RuleMark(x: .value("Time", selected.id))
                    .foregroundStyle(.secondary)
                    .lineStyle(StrokeStyle(lineWidth: 1))
                    .annotation(position: .top, overflowResolution: .init(x: .fit(to: .chart), y: .fit(to: .chart))) {
                        tooltip(selected, secondsAgo: last - selected.id)
                    }
            }
        }
        .chartXScale(domain: (last - Self.window + 1)...max(last, 1))
        .chartYScale(domain: 0...top)
        .chartXAxis(.hidden)
        .chartYAxis {
            AxisMarks(position: .trailing, values: [0, top / 2, top]) { value in
                AxisGridLine().foregroundStyle(Color.secondary.opacity(0.25))
                AxisValueLabel {
                    if let rate = value.as(Double.self), rate > 0 { Text(rate.rateText).monospacedDigit() }
                }
            }
        }
        .chartXSelection(value: $selectedID)
        .frame(height: 140)
        .overlay {
            if samples.count < 2 {
                Text("Waiting for traffic samples").font(.footnote).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Traffic over the last minute")
        .accessibilityValue("Peak \(peak.rateText)")
    }

    /// A round number of KB, MB… above the peak, so that the labels stay short
    /// and the scale does not move with every sample.
    private static func axisTop(_ peak: Double) -> Double {
        var unit = 1024.0
        while peak > unit * 1000 { unit *= 1024 }
        let steps: [Double] = [2, 4, 10, 20, 40, 100, 200, 400, 1000]
        return unit * (steps.first { peak <= $0 * unit } ?? 1000)
    }

    private var selected: VPNController.RateSample? { selectedID.flatMap { id in samples.first { $0.id == id } } }

    @ChartContentBuilder
    private func series(_ id: Int, _ rate: Double, name: String, tint: Color) -> some ChartContent {
        AreaMark(x: .value("Time", id), y: .value("Rate", rate), series: .value("Direction", name), stacking: .unstacked)
            .foregroundStyle(tint.opacity(0.12))
        LineMark(x: .value("Time", id), y: .value("Rate", rate), series: .value("Direction", name))
            .foregroundStyle(tint)
            .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
    }

    private func tooltip(_ sample: VPNController.RateSample, secondsAgo: Int) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(secondsAgo) s ago").foregroundStyle(.secondary)
            Label { Text(sample.down.rateText) } icon: { Image(systemName: "arrow.down").foregroundStyle(Theme.download) }
            Label { Text(sample.up.rateText) } icon: { Image(systemName: "arrow.up").foregroundStyle(Theme.upload) }
        }
        .font(.caption2)
        .monospacedDigit()
        .padding(6)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
    }
}
