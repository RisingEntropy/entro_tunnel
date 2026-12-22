import SwiftUI

struct LogsView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var source = LogSource.tunnel
    @State private var lines: [String] = []
    @State private var filter = ""
    @State private var follows = true
    @State private var error: String?
    @State private var confirmsClear = false

    private var shown: [String] {
        filter.isEmpty ? lines : lines.filter { $0.localizedCaseInsensitiveContains(filter) }
    }

    var body: some View {
        let shown = shown
        NavigationStack {
            VStack(spacing: 0) {
                Picker("Log", selection: $source) {
                    Text("Tunnel").tag(LogSource.tunnel)
                    Text("App").tag(LogSource.app)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                .padding(.bottom, 8)
                if let error { Notice(.error, error).padding(.horizontal) }
                content(shown)
            }
            .background(Theme.background)
            .navigationTitle("Logs")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $filter, prompt: "Filter")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Toggle("Follow", systemImage: "arrow.down.to.line", isOn: $follows)
                        .accessibilityHint("Keeps the newest line in view")
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu("More", systemImage: "ellipsis") {
                        Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = shown.joined(separator: "\n") }
                            .disabled(shown.isEmpty)
                        ShareLink(item: shown.joined(separator: "\n")).disabled(shown.isEmpty)
                        Button("Clear", systemImage: "trash", role: .destructive) { confirmsClear = true }
                            .disabled(lines.isEmpty)
                    }
                }
            }
            .alert("Clear this log?", isPresented: $confirmsClear) {
                Button("Clear", role: .destructive) { Task { await clear() } }
                Button("Cancel", role: .cancel) {}
            }
        }
        .task(id: RefreshKey(source: source, active: scenePhase == .active)) {
            guard scenePhase == .active else { return }
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .onChange(of: source) { lines = [] }
    }

    private struct RefreshKey: Equatable {
        let source: LogSource
        let active: Bool
    }

    @ViewBuilder
    private func content(_ shown: [String]) -> some View {
        if shown.isEmpty {
            if filter.isEmpty {
                ContentUnavailableView("No logs yet", systemImage: "text.alignleft",
                                       description: Text("Connect or run a test to see activity."))
                    .frame(maxHeight: .infinity)
            } else {
                ContentUnavailableView.search(text: filter).frame(maxHeight: .infinity)
            }
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(shown.enumerated()), id: \.offset) { index, line in
                            LogLine(text: line).id(index)
                        }
                    }
                    .padding()
                }
                .onChange(of: shown, initial: true) {
                    if follows { proxy.scrollTo(shown.count - 1, anchor: .bottom) }
                }
                .onChange(of: follows) {
                    if follows { proxy.scrollTo(shown.count - 1, anchor: .bottom) }
                }
            }
        }
    }

    private func refresh() async {
        let source = source
        do {
            let latest = try await offMain { try LogReader.tail(source) }
            guard !Task.isCancelled else { return }
            if latest != lines { lines = latest }
            error = nil
        } catch {
            if !Task.isCancelled { self.error = error.localizedDescription }
        }
    }

    private func clear() async {
        let source = source
        do {
            try await offMain { try LogReader.clear(source) }
            await refresh()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct LogLine: View {
    let text: String

    var body: some View {
        Text(verbatim: text)
            .font(.caption.monospaced())
            .foregroundStyle(tint)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var tint: Color {
        // The level follows the timestamp.
        let head = text.prefix(31)
        if head.contains("ERROR") { return Theme.bad }
        if head.contains("WARN") { return Theme.warn }
        return .primary
    }
}
