import SwiftUI

struct ChainEditor: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let state = model.state
        let servers = state.activeProfile?.servers ?? []
        let chain = state.activeProfile?.chain ?? []
        let unused = servers.filter { !chain.contains($0.name) }
        let locked = model.tunnelIsActive
        BrandForm {
            Section {
                if locked {
                    Notice(.info, String(localized: "Disconnect to change the chain."))
                }
                if let problem = Validation.chainProblem(state.hops) { Notice(.error, problem) }
                if state.hops.isEmpty {
                    Text("Off. The selected server is used directly.").foregroundStyle(.secondary)
                } else {
                    Text("\(state.hops.map(\.name).joined(separator: " → ")) → internet").font(.headline)
                }
            } footer: {
                Text("Relays your traffic through several servers of the active profile, in this order. Needs at least 2 hops. QUIC works only as the first hop.")
            }
            Section("Order") {
                ForEach(Array(chain.enumerated()), id: \.element) { index, name in
                    hop(index + 1, name, server: servers.first { $0.name == name })
                }
                .onDelete { offsets in edit { $0.remove(atOffsets: offsets) } }
                .onMove { from, to in edit { $0.move(fromOffsets: from, toOffset: to) } }
                if chain.isEmpty { Text("No hops").foregroundStyle(.secondary) }
            }
            .disabled(locked)
            Section("Available servers") {
                ForEach(unused) { server in
                    Button {
                        edit { $0.append(server.name) }
                    } label: {
                        HStack {
                            Label(server.name, systemImage: "plus.circle.fill")
                            Spacer()
                            Tag(text: Text(verbatim: server.transport.shortLabel))
                        }
                    }
                    .accessibilityHint("Adds this server to the end of the chain")
                }
                if servers.isEmpty {
                    Text("The active profile has no servers.").foregroundStyle(.secondary)
                } else if unused.isEmpty {
                    Text("All servers are in the chain.").foregroundStyle(.secondary)
                }
            }
            .disabled(locked)
            if !chain.isEmpty {
                Section {
                    Button("Turn off chain", role: .destructive) { edit { $0 = [] } }
                }
                .disabled(locked)
            }
        }
        // Reordering is the point of this screen, so the handles are always there.
        .environment(\.editMode, .constant(locked ? .inactive : .active))
        .navigationTitle("Proxy chain")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func edit(_ change: (inout [String]) -> Void) {
        model.commit { $0.editChain(change) }
    }

    private func hop(_ number: Int, _ name: String, server: ServerEntry?) -> some View {
        HStack(spacing: 12) {
            Text(number, format: .number)
                .font(.footnote.weight(.bold))
                .monospacedDigit()
                .foregroundStyle(Color.accentColor)
                .frame(minWidth: 26, minHeight: 26)
                .background(Color.accentColor.opacity(0.14), in: Circle())
            Text(name)
            Spacer()
            if let server { Tag(text: Text(verbatim: server.transport.shortLabel)) }
        }
        .accessibilityElement(children: .combine)
    }
}
