# NetCop

NetCop is a macOS app that shows which apps and processes are sending traffic to which hosts. Each row shows the sender, destination hostname or IP, protocol, port, bytes sent, and last packet time. It monitors traffic without a proxy, client changes, or a Network Extension. It does not block connections.

## Build and run

Requires macOS 15 or later, Xcode with the macOS SDK, and [XcodeGen](https://github.com/yonaskolb/XcodeGen). No paid Apple Developer account is required.

From the repository root:

```sh
brew install xcodegen
make monitor
```

The build generates the Xcode project from `project.yml`. After the first build, you can open `build/DerivedData/Build/Products/Debug/NetCop.app` directly.

macOS asks for administrator approval to start the bundled packet capture tool. The viewer runs as your normal user. Cancel to view history without starting capture, or choose **Start capture** to retry. Closing the window stops a capture started by the app. If a standalone capture is already running, the app uses it and leaves it running on exit.

- **Live** shows connections with outgoing packets in the last 30 seconds, newest first. Active connections update at most once every two seconds.
- **History** shows up to 1,000 recent connections from the capture log. Search by app, process, PID, host, IP, port, protocol, or interface.

## Privacy and limitations

Use NetCop only on a Mac you are authorized to monitor. Capture is system-wide and may include traffic from other users. NetCop uses libpcap and macOS process metadata. It inspects inbound DNS and mDNS answers to associate IPs with names and may issue reverse DNS queries through the system resolver. It does not save raw packets.

**Logs contain sensitive metadata**, including timestamps, local and remote addresses, hostnames, process names, and PIDs. The current log is `~/Library/Logs/NetCop/netcop.log`. It rotates at 5 MiB and keeps three backups. Logs persist after quitting. Do not post raw logs, packet captures, or unredacted screenshots in issues.

Loopback traffic is excluded. Process attribution can miss short-lived sockets. Hostnames may be unavailable or misleading for shared IPs, cached answers, or encrypted DNS. VPNs and tunnels can cause missing or duplicate traffic.

## Development

| Command | Purpose |
| --- | --- |
| `make test` | Run the C capture and Swift viewer tests without administrator privileges. |
| `make ui-build` | Build the app and embedded helper without starting capture. |
| `make capture` | Run standalone capture with `sudo`. Stop with Ctrl-C. |
| `make logs` | Follow the local log across rotation. |
| `make clean` | Remove build output without deleting capture logs. |
