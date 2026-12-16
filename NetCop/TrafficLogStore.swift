import Combine
import Foundation

@MainActor
final class TrafficLogStore: ObservableObject {
    @Published private(set) var flows: [TrafficFlow] = []
    @Published private(set) var capturing = false
    @Published private(set) var launching = false
    @Published private var launchError: String?
    @Published private(set) var now = Date()
    private(set) var session = 0

    var captureStatus: String {
        if capturing { return "Capturing" }
        if launching { return "Waiting for administrator approval…" }
        return launchError ?? "Stopped"
    }

    @Published private(set) var logAvailable = false
    @Published private(set) var errorMessage: String?

    private let logURL: URL
    private var offset: UInt64 = 0
    private var fileNumber: UInt64?
    private var pendingData = Data()
    private var timer: Timer?

    init(logURL: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/NetCop/netcop.log")) {
        self.logURL = logURL
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refresh()
            }
        }
    }

    deinit {
        timer?.invalidate()
    }

    private var captureLocked: Bool {
        let directory = logURL.deletingLastPathComponent().path
        let descriptor = open(directory, O_RDONLY | O_DIRECTORY | O_SHLOCK | O_NONBLOCK)
        guard descriptor >= 0 else { return errno == EWOULDBLOCK }
        close(descriptor)
        return false
    }

    nonisolated static func captureProcess() -> Process? {
        let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/netcop")
        guard FileManager.default.isExecutableFile(atPath: helper.path) else { return nil }
        let script = """
        on run argv
            set commandLine to "exec " & quoted form of (item 1 of argv) & " --viewer " & quoted form of (item 2 of argv) & " > /dev/null"
            do shell script commandLine with administrator privileges with prompt "NetCop needs administrator access to monitor outbound network traffic."
        end run
        """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script, helper.path, String(getpid())]
        process.standardOutput = FileHandle.nullDevice
        return process
    }

    func startCapture(makeProcess: () -> Process? = TrafficLogStore.captureProcess) async {
        guard !launching else { return }
        refresh()
        guard !capturing else { return }
        guard let process = makeProcess() else {
            launchError = "Capture tool missing"
            return
        }
        launching = true
        launchError = nil
        let status: Int32 = await withCheckedContinuation { continuation in
            process.terminationHandler = { finished in
                continuation.resume(returning: finished.terminationStatus)
            }
            do {
                try process.run()
            } catch {
                continuation.resume(returning: -1)
            }
        }
        launching = false
        refresh()
        if status != 0 && !capturing { launchError = "Capture not started" }
    }

    func refresh() {
        capturing = captureLocked
        if capturing { launchError = nil }
        defer { if capturing { now = Date() } }
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: logURL.path) else {
            logAvailable = false
            errorMessage = nil
            return
        }
        logAvailable = true
        errorMessage = nil
        let size = (attributes[.size] as? NSNumber)?.uint64Value ?? 0
        let currentFileNumber = (attributes[.systemFileNumber] as? NSNumber)?.uint64Value
        if currentFileNumber != fileNumber || size < offset {
            offset = 0
            pendingData.removeAll(keepingCapacity: true)
            fileNumber = currentFileNumber
        }
        guard let file = try? FileHandle(forReadingFrom: logURL) else {
            errorMessage = "Could not open the capture log."
            return
        }
        defer { try? file.close() }
        do {
            try file.seek(toOffset: offset)
            let data = try file.readToEnd() ?? Data()
            offset += UInt64(data.count)
            consume(data)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func consume(_ data: Data) {
        guard !data.isEmpty else { return }
        var combined = pendingData
        combined.append(data)
        guard let newline = combined.lastIndex(of: 0x0A) else {
            pendingData = combined
            return
        }
        let completeData = combined.prefix(through: newline)
        pendingData = Data(combined.suffix(from: combined.index(after: newline)))
        let text = String(decoding: completeData, as: UTF8.self)
        let newFlows = text.split(separator: "\n").compactMap { rawLine -> TrafficFlow? in
            let line = String(rawLine).trimmingCharacters(in: .newlines)
            if line.contains("[INFO] NetCop capture starting") {
                session += 1
            }
            return TrafficFlowParser.parse(line, session: session)
        }
        if !newFlows.isEmpty {
            flows = TrafficFlowParser.merging(newFlows, into: flows)
        }
    }
}
