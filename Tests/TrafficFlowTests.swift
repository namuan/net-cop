import Foundation

@main
struct TrafficFlowTests {
    @MainActor
    static func main() async throws {
        let liveLine = "2026-12-17 00:25:07 [LIVE] en0 fe80::1:63204 -> 2001:db8::10:51205 TCP destination_host=\"example.test\" flow_id=123 pid=956 process=\"Browser Helper\" packets=3 captured_bytes=180 first_seen=2026-12-17 00:25:06 last_seen=2026-12-17 00:25:07 duration_seconds=1 end_reason=active app=\"Example Browser\""
        let finalLine = liveLine
            .replacingOccurrences(of: "00:25:07 [LIVE]", with: "00:25:41 [FLOW]")
            .replacingOccurrences(of: "end_reason=active", with: "end_reason=idle")
        let shortLine = "2026-12-17 00:25:09 [FLOW] en0 192.0.2.3:50921 -> 203.0.113.20:443 TCP flow_id=456 pid=111 process=\"curl\" packets=2 captured_bytes=120 duration_seconds=0 end_reason=tcp_fin_rst"
        let legacyLine = shortLine.replacingOccurrences(of: " flow_id=456 pid=111 process=\"curl\"", with: " pid=0 process=\"unknown\"")
        guard let live = TrafficFlowParser.parse(liveLine),
              let final = TrafficFlowParser.parse(finalLine),
              let short = TrafficFlowParser.parse(shortLine),
              let legacy = TrafficFlowParser.parse(legacyLine) else {
            fatalError("Flow parser rejected a valid log line")
        }
        precondition(live.sourceIP == "fe80::1")
        precondition(live.destinationIP == "2001:db8::10")
        precondition(live.destinationPort == 51205)
        precondition(live.hostLabel == "example.test")
        precondition(live.appLabel == "Example Browser" && live.processName == "Browser Helper")
        precondition(live.packets == 3 && live.capturedBytes == 180)
        precondition(short.hostLabel == "203.0.113.20" && short.appLabel == "curl")
        precondition(legacy.appLabel == "Unknown process")
        precondition(live.isLive && !final.isLive && live.id == final.id)
        precondition(live.lastSeen == final.lastSeen)

        let rows = TrafficFlowParser.merging([short, final, live], into: [live])
        precondition(rows == [short, final])
        precondition(TrafficFlowParser.merging([final], into: [short], limit: 1) == [short])
        let now = live.lastSeen.addingTimeInterval(30)
        precondition(TrafficFlow.activity(in: rows, search: "", liveSession: 0, now: now) == [short])
        precondition(TrafficFlow.activity(in: rows, search: "", liveSession: 1, now: now).isEmpty)
        for query in ["example browser", "Helper", "EXAMPLE.TEST", "2001:db8", "956", "51205"] {
            precondition(TrafficFlow.activity(in: rows, search: query, liveSession: nil, now: now) == [final])
        }

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("netcop.log")
        let start = "2026-12-17 00:25:06 [INFO] NetCop capture starting\n"
        try Data((start + liveLine + "\n" + shortLine).utf8).write(to: url)
        let store = TrafficLogStore(logURL: url)
        precondition(!store.capturing, "Historical log entries cannot prove capture is running")
        await store.startCapture { nil }
        precondition(store.captureStatus == "Capture tool missing")
        await store.startCapture {
            let failed = Process()
            failed.executableURL = URL(fileURLWithPath: "/usr/bin/false")
            return failed
        }
        precondition(store.captureStatus == "Capture not started" && !store.launching)
        await store.startCapture {
            let retry = Process()
            retry.executableURL = URL(fileURLWithPath: "/usr/bin/true")
            return retry
        }
        precondition(store.captureStatus == "Stopped" && !store.launching)
        let external = open(directory.path, O_RDONLY | O_DIRECTORY | O_EXLOCK | O_NONBLOCK)
        precondition(external >= 0)
        await store.startCapture { fatalError("An existing capture must not prompt for authorization") }
        precondition(store.capturing && store.flows.count == 1)
        let displayTime = live.lastSeen.addingTimeInterval(3)
        let initial = TrafficFlow.activity(in: store.flows, search: "", liveSession: store.session, now: displayTime)
        precondition(initial.map(\.id) == [live.id])
        try append("\n" + finalLine + "\n2026-12-17 00:25:42 [INFO] NetCop capture stopped\n", to: url)
        store.refresh()
        let updated = TrafficFlow.activity(in: store.flows, search: "", liveSession: store.session, now: displayTime)
        precondition(updated.map(\.id) == [short.id, live.id] && updated.allSatisfy { !$0.isLive })
        close(external)
        store.refresh()
        precondition(!store.capturing && store.flows.count == 2)
        precondition(store.flows.allSatisfy { !$0.isLive })
        try append(start, to: url)
        let restarted = open(directory.path, O_RDONLY | O_DIRECTORY | O_EXLOCK | O_NONBLOCK)
        precondition(restarted >= 0)
        store.refresh()
        precondition(store.capturing && store.session == 2)
        precondition(TrafficFlow.activity(in: store.flows, search: "", liveSession: store.session, now: now).isEmpty)
        try Data((liveLine + "\n").utf8).write(to: url, options: .atomic)
        store.refresh()
        precondition(store.flows.count == 2)
        let rotated = TrafficLogStore(logURL: url)
        precondition(rotated.capturing && rotated.flows.first?.appLabel == "Example Browser")
        close(restarted)
        rotated.refresh()
        precondition(!rotated.capturing)
        print("Traffic activity, labels, search, history, rotation, launch failure, retry, restart and capture lock tests passed")
    }

    static func append(_ text: String, to url: URL) throws {
        let file = try FileHandle(forWritingTo: url)
        defer { try? file.close() }
        try file.seekToEnd()
        try file.write(contentsOf: Data(text.utf8))
    }
}
