import SwiftUI

/// Sheet asking for a unique name.
struct NameEditor: View {
    let title: LocalizedStringKey
    let taken: Set<String>
    /// Throws when the name could not be saved; the sheet then stays open.
    let save: (String) throws -> Void
    @State private var name: String
    @State private var error: String?
    @FocusState private var focused: Bool
    @Environment(\.dismiss) private var dismiss

    init(title: LocalizedStringKey, name: String = "", taken: Set<String>, save: @escaping (String) throws -> Void) {
        self.title = title
        self.taken = taken
        self.save = save
        _name = State(initialValue: name)
    }

    private var problem: String? { Validation.name(name.trimmed, taken: taken) }

    var body: some View {
        NavigationStack {
            BrandForm {
                Section {
                    TextField("Name", text: $name, prompt: Text("home / work / tokyo"))
                        .autocorrectionDisabled()
                        .focused($focused)
                        .submitLabel(.done)
                        .onSubmit(submit)
                    if let shown = error ?? (name.isEmpty ? nil : problem) { Notice(.error, shown) }
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: submit).disabled(problem != nil) }
            }
        }
        .presentationDetents([.medium])
        .hostsImportConfirmation()
        .onAppear { focused = true }
        .onChange(of: name) { error = nil }
    }

    private func submit() {
        guard problem == nil else { return }
        do {
            try save(name.trimmed)
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
