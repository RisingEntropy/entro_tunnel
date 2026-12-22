import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        @Bindable var model = model
        Group {
            if let error = model.loadError {
                LoadFailureView(error: error)
            } else {
                TabView(selection: $model.tab) {
                    HomeView()
                        .tabItem { Label("Home", systemImage: "power") }
                        .tag(AppTab.home)
                    ProfilesView()
                        .tabItem { Label("Profiles", systemImage: "server.rack") }
                        .tag(AppTab.profiles)
                    RulesView()
                        .tabItem { Label("Rules", systemImage: "arrow.triangle.branch") }
                        .tag(AppTab.rules)
                    LogsView()
                        .tabItem { Label("Logs", systemImage: "text.alignleft") }
                        .tag(AppTab.logs)
                    SettingsView()
                        .tabItem { Label("Settings", systemImage: "gearshape") }
                        .tag(AppTab.settings)
                }
            }
        }
        .hostsImportConfirmation()
        .errorAlert("Couldn't save", message: $model.saveError)
        .onChange(of: scenePhase, initial: true) {
            model.vpn.setForeground(scenePhase == .active)
            // Data protection may have blocked a launch right after a reboot.
            if scenePhase == .active && model.loadError != nil { model.load() }
        }
        .onChange(of: model.vpn.phase) { model.phaseChanged() }
    }
}

private struct LoadFailureView: View {
    @Environment(AppModel.self) private var model
    let error: String
    @State private var confirmsErase = false

    var body: some View {
        ContentUnavailableView {
            Label("Configuration can't be read", systemImage: "exclamationmark.triangle")
        } description: {
            Text("Your saved data was left untouched.")
            Text(error)
        } actions: {
            Button("Try again") { model.load() }.buttonStyle(.borderedProminent)
            if model.tunnelIsActive {
                Button("Disconnect") { Task { await model.vpn.disconnect() } }
            }
            Button("Erase and start over", role: .destructive) { confirmsErase = true }
        }
        .background(Theme.background)
        .confirmationDialog("Erase all profiles, credentials and settings?", isPresented: $confirmsErase, titleVisibility: .visible) {
            Button("Erase", role: .destructive) { model.eraseConfiguration() }
        } message: {
            Text("This can't be undone.")
        }
    }
}
