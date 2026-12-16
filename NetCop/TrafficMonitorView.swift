import SwiftUI

struct TrafficMonitorView: View {
    @ObservedObject var store: TrafficLogStore
    @State private var searchText = ""
    @State private var showHistory = false

    private var live: Bool { store.capturing && !showHistory }

    var body: some View {
        let rows = TrafficFlow.activity(in: store.flows, search: searchText, liveSession: live ? store.session : nil, now: store.now)
        VStack(spacing: 0) {
            header
            Divider()
            if let error = store.errorMessage {
                ContentUnavailableView("Couldn’t read capture log", systemImage: "exclamationmark.triangle", description: Text(error))
            } else if !store.logAvailable || (!store.capturing && store.flows.isEmpty) {
                ContentUnavailableView(store.launching ? "Starting capture" : "No traffic recorded", systemImage: "network", description: Text("Approve the macOS permission request to monitor outbound traffic."))
            } else if rows.isEmpty && !searchText.isEmpty {
                ContentUnavailableView.search(text: searchText)
            } else if rows.isEmpty {
                ContentUnavailableView("Waiting for outbound traffic", systemImage: "waveform.path.ecg", description: Text("Apps and destinations will appear here as your Mac sends data."))
            } else {
                connections(rows)
            }
            Divider()
            HStack {
                Text(rows.count == 1 ? "1 connection" : "\(rows.count) connections")
                Spacer()
                Text(live ? "Last 30 seconds · Newest first" : "History · Newest first")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 18)
            .padding(.vertical, 9)
        }
        .frame(minWidth: 860, minHeight: 480)
        .background(Color(nsColor: .windowBackgroundColor))
        .onChange(of: store.session) { showHistory = false }
    }

    private var header: some View {
        HStack(spacing: 18) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Outbound traffic")
                    .font(.title2.weight(.semibold))
                HStack(spacing: 6) {
                    Circle()
                        .fill(store.capturing ? Color.green : Color.secondary)
                        .frame(width: 8, height: 8)
                    Text(store.captureStatus)
                    if !store.capturing && !store.launching {
                        Button("Start capture") { Task { await store.startCapture() } }
                    }
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            Spacer()
            if store.capturing {
                Picker("Traffic", selection: $showHistory) {
                    Text("Live").tag(false)
                    Text("History").tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 168)
            }
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                TextField("Search app, host or IP", text: $searchText)
                    .textFieldStyle(.plain)
                    .foregroundStyle(.primary)
                if !searchText.isEmpty {
                    Button("Clear search", systemImage: "xmark.circle.fill") { searchText = "" }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.plain)
                }
            }
            .foregroundStyle(.secondary)
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(width: 240)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
    }

    private func connections(_ rows: [TrafficFlow]) -> some View {
        Table(rows) {
            TableColumn("App / Process") { flow in
                SenderCell(flow: flow)
            }
            .width(min: 165, ideal: 240)
            TableColumn("Destination") { flow in
                DestinationCell(flow: flow)
            }
            .width(min: 210, ideal: 360)
            TableColumn("Protocol / Port") { flow in
                Text(flow.destinationPort > 0 ? "\(flow.proto) / \(flow.destinationPort)" : flow.proto)
                    .monospacedDigit()
                    .help("\(flow.interfaceName) · Source: \(flow.sourceIP) · Port \(flow.sourcePort)")
            }
            .width(108)
            TableColumn("Sent") { flow in
                Text(ByteCountFormatter.string(fromByteCount: Int64(clamping: flow.capturedBytes), countStyle: .memory))
                    .monospacedDigit()
                    .help("\(flow.packets.formatted()) packets · \(flow.durationSeconds)s")
            }
            .width(88)
            TableColumn("Last seen") { flow in
                VStack(alignment: .leading, spacing: 3) {
                    Text(flow.lastSeen, format: .dateTime.hour().minute().second())
                        .monospacedDigit()
                    if live {
                        let age = Int(store.now.timeIntervalSince(flow.lastSeen))
                        Text(age < 3 ? "Just now" : "\(age)s ago")
                            .foregroundStyle(age < 3 ? Color.green : Color.secondary)
                            .font(.caption)
                    } else {
                        Text(flow.lastSeen, format: .dateTime.month().day().year())
                            .foregroundStyle(.secondary)
                            .font(.caption)
                    }
                }
            }
            .width(112)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .environment(\.defaultMinListRowHeight, 48)
    }
}

private struct SenderCell: View {
    let flow: TrafficFlow

    private var details: String {
        var parts = [String]()
        if flow.appName != nil && flow.processName != flow.appLabel && flow.processName != "unknown" {
            parts.append(flow.processName)
        }
        if flow.processID > 0 { parts.append("PID \(flow.processID)") }
        return parts.isEmpty ? "PID unavailable" : parts.joined(separator: " · ")
    }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: flow.appName != nil ? "macwindow" : flow.processID > 0 ? "terminal" : "questionmark.app")
                .font(.title3)
                .foregroundStyle(flow.processID > 0 ? Color.accentColor : Color.secondary)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text(flow.appLabel).fontWeight(.medium)
                Text(details).font(.caption).foregroundStyle(.secondary)
            }
            .lineLimit(1)
        }
        .help("\(flow.appLabel) · \(details)")
    }
}

private struct DestinationCell: View {
    let flow: TrafficFlow

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "arrow.right")
                .foregroundStyle(.secondary)
                .accessibilityLabel("to")
            VStack(alignment: .leading, spacing: 3) {
                Text(flow.hostLabel)
                    .fontWeight(.medium)
                    .truncationMode(.middle)
                if flow.destinationHostname != nil {
                    Text(flow.destinationIP)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .lineLimit(1)
            .textSelection(.enabled)
        }
        .help(flow.destinationHostname == nil ? flow.destinationIP : "\(flow.hostLabel) · \(flow.destinationIP)")
    }
}
