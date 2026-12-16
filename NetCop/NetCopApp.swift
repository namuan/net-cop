import SwiftUI

final class NetCopDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct NetCopApp: App {
    @NSApplicationDelegateAdaptor(NetCopDelegate.self) private var delegate
    @StateObject private var store = TrafficLogStore()

    var body: some Scene {
        Window("NetCop Traffic", id: "traffic") {
            TrafficMonitorView(store: store)
                .task { await store.startCapture() }
        }
        .defaultSize(width: 1100, height: 720)
    }
}
