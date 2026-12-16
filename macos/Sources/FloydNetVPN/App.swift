import AppKit
import FNVPNCore
import SwiftUI

@main
struct FloydNetVPNApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = AppModel()

    init() {
        let args = CommandLine.arguments
        if args.contains("--selftest") { exit(SelfTest.run() ? 0 : 1) }
        if let dir = ProcessInfo.processInfo.environment["FNVPN_SNAPSHOT"] {
            MainActor.assumeIsolated { Snapshots.render(to: dir) }
            exit(0)
        }
    }

    var body: some Scene {
        Window("FloydNet VPN", id: "main") {
            MainView()
                .environmentObject(model)
                .task { await model.start() }
        }
        .windowResizability(.contentMinSize)
        .defaultSize(width: 620, height: 640)

        MenuBarExtra {
            MenuBarContent().environmentObject(model)
        } label: {
            Image(systemName: menuIcon)
        }
    }

    private var menuIcon: String {
        switch model.phase {
        case .connected: return "lock.shield.fill"
        case .signIn, .enrolling, .connecting: return "shield.lefthalf.filled"
        default: return "shield"
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
