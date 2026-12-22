import SwiftUI

struct ConnectButton: View {
    let phase: VPNController.Phase
    let isEnabled: Bool
    let action: () -> Void
    @ScaledMetric(relativeTo: .largeTitle) private var scaled = 148.0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var size: Double { min(scaled, 200) }

    var body: some View {
        Button(action: action) {
            ZStack {
                Circle().fill(isOn ? AnyShapeStyle(Color.accentColor.gradient) : AnyShapeStyle(Theme.panel))
                    .shadow(color: isOn ? Color.accentColor.opacity(0.45) : .black.opacity(0.12), radius: isOn ? 14 : 10, y: 4)
                Circle().strokeBorder(ring.opacity(isBusy ? 0.25 : 1), lineWidth: 4)
                if isBusy { SpinningArc(tint: ring, animated: !reduceMotion) }
                Image(systemName: "power")
                    .font(.system(size: size * 0.36, weight: .semibold))
                    .foregroundStyle(isOn ? AnyShapeStyle(.white) : AnyShapeStyle(isEnabled ? Color.accentColor : Color.secondary))
            }
            .frame(width: size, height: size)
            .contentShape(Circle())
        }
        .buttonStyle(PressableStyle())
        .disabled(!isEnabled)
        .animation(.easeInOut(duration: 0.3), value: phase)
        .sensoryFeedback(.success, trigger: phase) { $1 == .connected && $0 != .connected }
        .accessibilityLabel(label)
    }

    private var isOn: Bool { phase == .connected }

    private var isBusy: Bool {
        switch phase {
        case .connecting, .reconnecting, .disconnecting: true
        default: false
        }
    }

    private var ring: Color {
        switch phase {
        case .connected: .white.opacity(0.35)
        case .reconnecting: Theme.warn
        case .connecting: .accentColor
        case .disconnecting: .secondary
        case .disconnected: isEnabled ? .accentColor.opacity(0.55) : .secondary.opacity(0.3)
        case .unavailable: .secondary.opacity(0.3)
        }
    }

    private var label: LocalizedStringKey {
        switch phase {
        case .connecting: "Cancel connecting"
        case .connected, .reconnecting, .disconnecting: "Disconnect"
        case .disconnected, .unavailable: "Connect"
        }
    }
}

private struct SpinningArc: View {
    let tint: Color
    let animated: Bool

    var body: some View {
        TimelineView(.animation(paused: !animated)) { context in
            let turns = context.date.timeIntervalSinceReferenceDate / 1.2
            Circle()
                .inset(by: 2)
                .trim(from: 0, to: 0.28)
                .stroke(tint, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(animated ? turns.truncatingRemainder(dividingBy: 1) * 360 : -90))
        }
    }
}

private struct PressableStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}
