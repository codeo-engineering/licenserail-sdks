import SwiftUI
import UIKit
import LicenseRail

@main
struct LicenseRailTestApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

/// One line of the test log.
struct Step: Identifiable {
    let id = UUID()
    let ok: Bool?   // nil: information, not a pass/fail
    let text: String
}

@MainActor
final class Tester: ObservableObject {
    @Published var steps: [Step] = []
    @Published var running = false
    private var client: LicenseClient?

    private func log(_ ok: Bool?, _ text: String) { steps.append(Step(ok: ok, text: text)) }

    private func makeClient() -> LicenseClient? {
        if let client { return client }
        do {
            let c = try LicenseClient(options: .init(serverURL: Config.serverURL, vendor: Config.vendor, product: Config.product,
                                                     appVersion: Config.appVersion, publicKeyPEM: Config.publicKeyPEM))
            client = c
            return c
        } catch {
            log(false, "Client could not be created: \(error). Check Config.swift.")
            return nil
        }
    }

    private func describe(_ r: CheckResult) -> String {
        guard let l = r.license else { return "status \(r.status.rawValue)" }
        return "status \(r.status.rawValue), key \(l.licenseKey), test \(l.isTest), offline until \(l.offlineUntil.formatted())"
    }

    /// Activate, verify offline, refresh online and check: the whole online path in one go.
    func runAll(key: String) async {
        running = true; defer { running = false }
        steps = []
        let device = UIDevice.current
        log(nil, "\(device.model), \(device.systemName) \(device.systemVersion), SDK client for \(Config.product)")
        guard let c = makeClient() else { return }
        log(true, "1. Client created (public key read)")

        let fp = LicenseClient.collectFingerprint(vendor: Config.vendor, product: Config.product)
        let parts = [fp.machineId, fp.diskId, fp.hostName, fp.boardId].filter { $0 != Licensing.unavailable }.count
        log(fp.os == "ios" && parts >= 2, "2. Device identified: os \(fp.os ?? "nil"), \(parts) of 4 identifiers")

        let a = await c.activate(licenseKey: key, machineName: device.name)
        log(a.success, "3. Activate: \(a.message)\(a.errorCode.map { " (\($0))" } ?? "")")
        guard a.success else { return }

        let local = c.evaluateLocal()
        log(local.isValid, "4. Offline verification: \(describe(local))")

        do {
            try await c.refresh()
            log(c.lastErrorCode == nil, "5. Online refresh\(c.lastErrorCode.map { ": refused (\($0))" } ?? ": new token stored")")
        } catch {
            log(false, "5. Online refresh failed: \(error.localizedDescription)")
        }

        let checked = await c.check()
        log(checked.isValid, "6. check(): \(describe(checked))")
        log(nil, "Next: airplane mode on, tap Check. Then close the app fully, open it again and tap Check. Finally tap Deactivate.")
    }

    /// check() as an app calls it on every start; in airplane mode it must stay valid from the stored token.
    func check() async {
        running = true; defer { running = false }
        guard let c = makeClient() else { return }
        let r = await c.check()
        log(r.isValid, "Check: \(describe(r))")
    }

    func deactivate() async {
        running = true; defer { running = false }
        guard let c = makeClient() else { return }
        let r = await c.deactivate()
        log(r.success, "Deactivate: \(r.message)\(r.errorCode.map { " (\($0))" } ?? "")")
        let after = c.evaluateLocal()
        log(after.status == .missing, "After deactivate: status \(after.status.rawValue) (expected missing)")
    }
}

struct ContentView: View {
    @StateObject private var tester = Tester()
    @State private var key = Config.licenseKey

    var body: some View {
        NavigationStack {
            List {
                Section("Test license key") {
                    TextField("TEST-...", text: $key)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                }
                Section {
                    Button("Run all steps") { Task { await tester.runAll(key: key) } }
                        .disabled(key.trimmingCharacters(in: .whitespaces).isEmpty)
                    Button("Check") { Task { await tester.check() } }
                    Button("Deactivate", role: .destructive) { Task { await tester.deactivate() } }
                }
                .disabled(tester.running)
                Section("Results") {
                    if tester.running { ProgressView() }
                    ForEach(tester.steps) { step in
                        Label {
                            Text(step.text).font(.callout).textSelection(.enabled)
                        } icon: {
                            Image(systemName: step.ok == nil ? "info.circle" : step.ok! ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                .foregroundStyle(step.ok == nil ? Color.secondary : step.ok! ? Color.green : Color.red)
                        }
                    }
                }
            }
            .navigationTitle("LicenseRail Test")
        }
    }
}
