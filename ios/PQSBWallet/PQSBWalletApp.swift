import SwiftUI
import BackgroundTasks

@main
struct PQSBWalletApp: App {
    init() {
        // Register the background vault refresh tasks at launch, before
        // the app finishes launching — BGTaskScheduler requires it.
        // These only read vault addresses and update balances; they never
        // spend or broadcast, and they need no password (see
        // BackgroundVaultManager in WalletCore.swift).
        BackgroundVaultScheduler.register()
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
