import SwiftUI

struct SettingsView: View {
    private enum Field { case ip, name }

    @Environment(AppModel.self) private var model
    @State private var requestedIP = ""
    @State private var deviceName = ""
    @FocusState private var focus: Field?

    var body: some View {
        NavigationStack {
            BrandForm {
                ReconnectNotice()
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        LabeledContent("Requested virtual IP") {
                            TextField("Requested virtual IP", text: $requestedIP, prompt: Text("Automatic"))
                                .technicalInput(.numbersAndPunctuation)
                                .multilineTextAlignment(.trailing)
                                .focused($focus, equals: .ip)
                        }
                        if focus != .ip, let ipProblem { Notice(.error, ipProblem) }
                    }
                    LabeledContent("Device name") {
                        TextField("Device name", text: $deviceName, prompt: Text(verbatim: "my-iphone"))
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)
                            .focused($focus, equals: .name)
                            .submitLabel(.done)
                    }
                } header: {
                    Text("This device")
                } footer: {
                    Text("The name and address are sent to the server as a request. Current EntroTunnel servers ignore it and use what is configured for this token.")
                }
                Section {
                    Toggle("IPv6 kill switch", isOn: binding(\.ipv6Killswitch))
                } footer: {
                    Text("If the server offers no IPv6, Global mode blocks this device's own IPv6 so it can't bypass the tunnel and reveal your real address. Turn it off to keep native IPv6 outside the tunnel.")
                }
                Section {
                    Toggle("Connect on demand", isOn: binding(\.onDemand))
                } footer: {
                    Text("iOS brings the tunnel back by itself whenever it drops, also after a restart, until you disconnect here. If you are not connected now, this starts with the next connection.")
                }
                Section {
                    HStack(spacing: 14) {
                        Image("Logo").resizable().frame(width: 52, height: 52).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: "EntroTunnel").font(.headline)
                            Text("Version \(Self.version)").font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                    Text("HTTP proxy mode, known from the desktop client, is not offered here: iOS suspends apps in the background, which would stop the proxy.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } header: {
                    Text("About")
                }
            }
            .navigationTitle("Settings")
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("Done") { focus = nil }
                }
            }
        }
        .onAppear(perform: readSettings)
        .onChange(of: focus) { old, _ in if old != nil { saveFields() } }
        .onDisappear(perform: saveFields)
    }

    private static let version: String = {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? ""
        let build = info?["CFBundleVersion"] as? String ?? ""
        return "\(short) (\(build))"
    }()

    private var ipProblem: String? {
        let ip = requestedIP.trimmed
        return ip.isEmpty || Validation.isIPv4(ip) ? nil : String(localized: "Enter an IPv4 address, for example 10.7.0.20. Not saved.")
    }

    private func binding(_ key: WritableKeyPath<ConnectionSettings, Bool>) -> Binding<Bool> {
        Binding(get: { model.state.settings[keyPath: key] },
                set: { value in model.commit { $0.settings[keyPath: key] = value } })
    }

    private func readSettings() {
        requestedIP = model.state.settings.requestedIP ?? ""
        deviceName = model.state.settings.clientName ?? ""
    }

    private func saveFields() {
        let ip = requestedIP.trimmed, name = deviceName.trimmed
        let ipIsValid = ipProblem == nil
        model.commit { state in
            if ipIsValid { state.settings.requestedIP = ip.isEmpty ? nil : ip }
            state.settings.clientName = name.isEmpty ? nil : name
        }
    }
}
