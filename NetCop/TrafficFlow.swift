import Foundation

struct TrafficFlow: Identifiable, Hashable {
    let id: String
    let lastSeen: Date
    let session: Int
    let isLive: Bool
    let interfaceName: String
    let sourceIP: String
    let sourcePort: Int
    let destinationIP: String
    let destinationPort: Int
    let proto: String
    let sourceHostname: String?
    let destinationHostname: String?
    let processID: Int
    let processName: String
    let appName: String?
    let packets: UInt64
    let capturedBytes: UInt64
    let durationSeconds: Int
    let endReason: String

    var appLabel: String {
        appName ?? (processName == "unknown" || processName.isEmpty ? "Unknown process" : processName)
    }

    var hostLabel: String {
        destinationHostname ?? destinationIP
    }

    static func activity(in flows: [TrafficFlow], search: String, liveSession: Int?, now: Date) -> [TrafficFlow] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return flows.filter { flow in
            if let liveSession {
                guard flow.session == liveSession, (0..<30).contains(now.timeIntervalSince(flow.lastSeen)) else { return false }
            }
            guard !query.isEmpty else { return true }
            return [flow.appLabel, flow.processName, flow.hostLabel, flow.destinationIP, flow.proto,
                    flow.interfaceName, String(flow.processID), String(flow.destinationPort)]
                .contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }
}

enum TrafficFlowParser {
    private static let logDate: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()

    static func parse(_ line: String, session: Int = 0) -> TrafficFlow? {
        let marker: Range<String.Index>
        let isLive: Bool
        if let liveMarker = line.range(of: " [LIVE] ") {
            marker = liveMarker
            isLive = true
        } else if let flowMarker = line.range(of: " [FLOW] ") {
            marker = flowMarker
            isLive = false
        } else {
            return nil
        }
        let timestamp = String(line[..<marker.lowerBound])
        let body = line[marker.upperBound...]
        let fields = body.split(separator: " ", maxSplits: 5, omittingEmptySubsequences: true)
        guard fields.count == 6, fields[2] == "->",
              let source = endpoint(String(fields[1])),
              let destination = endpoint(String(fields[3])) else { return nil }
        let metadata = String(fields[5])
        guard let packets = unsignedField("packets", in: metadata),
              let capturedBytes = unsignedField("captured_bytes", in: metadata),
              let durationSeconds = integerField("duration_seconds", in: metadata) else { return nil }
        let lastSeenText = metadata.range(of: " last_seen=").map { String(metadata[$0.upperBound...].prefix(19)) } ?? timestamp
        guard let lastSeen = logDate.date(from: lastSeenText) else { return nil }
        let flowID = unsignedField("flow_id", in: metadata).map { "flow-\($0)" } ?? UUID().uuidString
        return TrafficFlow(
            id: flowID,
            lastSeen: lastSeen,
            session: session,
            isLive: isLive,
            interfaceName: String(fields[0]),
            sourceIP: source.address,
            sourcePort: source.port,
            destinationIP: destination.address,
            destinationPort: destination.port,
            proto: String(fields[4]),
            sourceHostname: quotedField("source_host", in: metadata),
            destinationHostname: quotedField("destination_host", in: metadata),
            processID: integerField("pid", in: metadata) ?? 0,
            processName: quotedField("process", in: metadata) ?? "unknown",
            appName: quotedField("app", in: metadata),
            packets: packets,
            capturedBytes: capturedBytes,
            durationSeconds: durationSeconds,
            endReason: stringField("end_reason", in: metadata) ?? "unknown"
        )
    }

    static func merging(_ updates: [TrafficFlow], into existing: [TrafficFlow], limit: Int = 1000) -> [TrafficFlow] {
        var merged = Dictionary(uniqueKeysWithValues: existing.map { ($0.id, $0) })
        for update in updates {
            if let previous = merged[update.id], update.isLive,
               !previous.isLive || previous.packets > update.packets { continue }
            merged[update.id] = update
        }
        let ordered = merged.values.sorted {
            if $0.lastSeen != $1.lastSeen { return $0.lastSeen > $1.lastSeen }
            return $0.id > $1.id
        }
        return Array(ordered.prefix(limit))
    }

    private static func endpoint(_ value: String) -> (address: String, port: Int)? {
        guard let separator = value.lastIndex(of: ":"),
              let port = Int(value[value.index(after: separator)...]) else { return nil }
        return (String(value[..<separator]), port)
    }

    private static func quotedField(_ key: String, in value: String) -> String? {
        let marker = "\(key)=\""
        guard let start = value.range(of: marker)?.upperBound,
              let end = value[start...].firstIndex(of: "\"") else { return nil }
        return String(value[start..<end])
    }

    private static func integerField(_ key: String, in value: String) -> Int? {
        guard let raw = stringField(key, in: value) else { return nil }
        return Int(raw)
    }

    private static func unsignedField(_ key: String, in value: String) -> UInt64? {
        guard let raw = stringField(key, in: value) else { return nil }
        return UInt64(raw)
    }

    private static func stringField(_ key: String, in value: String) -> String? {
        let marker = "\(key)="
        guard let start = value.range(of: marker)?.upperBound else { return nil }
        let remainder = value[start...]
        if remainder.first == "\"", let end = remainder.dropFirst().firstIndex(of: "\"") {
            return String(remainder[remainder.index(after: remainder.startIndex)..<end])
        }
        let end = remainder.firstIndex(where: \.isWhitespace) ?? remainder.endIndex
        return String(remainder[..<end])
    }
}
