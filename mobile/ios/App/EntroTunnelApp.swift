import SwiftUI

@main
struct EntroTunnelApp: App {
    @State private var model: AppModel

    init() {
        Core.initLog(AppGroup.appLog)
        ExportedTOML.removeLeftovers()
        _model = State(initialValue: AppModel())
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .task {
                    await model.vpn.load()
                    // The tunnel may have ended while the app was not running.
                    model.phaseChanged()
                }
                .onOpenURL { model.open($0) }
        }
    }
}
