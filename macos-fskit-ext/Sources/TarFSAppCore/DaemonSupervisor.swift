import Darwin
import Foundation

public struct DaemonLaunchResult: Equatable {
    public let pid: Int32
    public let executablePath: String
    public let bindAddress: String
}

/// Supervises a child `tarfsd` process with a stdin-EOF watchdog pipe,
/// graceful `SIGTERM` shutdown with bounded `SIGKILL` escalation, and
/// stale-daemon / port-conflict diagnostics on unexpected exit.
@MainActor
public final class DaemonSupervisor {
    public private(set) var process: Process?
    private var watchdogWriteHandle: FileHandle?
    private var isStopping: Bool = false
    public private(set) var lastLaunchError: String?

    public var isRunning: Bool {
        process?.isRunning ?? false
    }

    public init() {}

    deinit {
        try? watchdogWriteHandle?.close()
    }

    public func closeWatchdogPipe() {
        if let handle = watchdogWriteHandle {
            try? handle.close()
            watchdogWriteHandle = nil
        }
    }

    @discardableResult
    public func launchTarfsd(
        executableURL: URL,
        bindAddress: String,
        runtimeDir: URL,
        extraArguments: [String] = [],
        onUnexpectedExit: (@MainActor (Int32, String) -> Void)? = nil
    ) throws -> DaemonLaunchResult {
        let trimmedBind = bindAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveBind = trimmedBind.isEmpty ? "127.0.0.1:7860" : trimmedBind
        var args = [
            "--bind", effectiveBind,
            "--runtime-dir", runtimeDir.path,
            "--exit-on-stdin-eof",
        ]
        args.append(contentsOf: extraArguments)
        return try launch(
            executableURL: executableURL,
            arguments: args,
            runtimeDir: runtimeDir,
            bindAddress: effectiveBind,
            useWatchdogPipe: true,
            onUnexpectedExit: onUnexpectedExit
        )
    }

    @discardableResult
    public func launch(
        executableURL: URL,
        arguments: [String],
        runtimeDir: URL,
        bindAddress: String = "127.0.0.1:7860",
        useWatchdogPipe: Bool = true,
        onUnexpectedExit: (@MainActor (Int32, String) -> Void)? = nil
    ) throws -> DaemonLaunchResult {
        closeWatchdogPipe()
        isStopping = false
        lastLaunchError = nil

        let fm = FileManager.default
        try fm.createDirectory(
            at: runtimeDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let logURL = runtimeDir.appendingPathComponent("tarfsd.log")
        if !fm.fileExists(atPath: logURL.path) {
            fm.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }

        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = arguments

        var readHandleToClose: FileHandle?
        if useWatchdogPipe {
            let pipe = Pipe()
            proc.standardInput = pipe.fileHandleForReading
            self.watchdogWriteHandle = pipe.fileHandleForWriting
            readHandleToClose = pipe.fileHandleForReading
        }

        var logStartOffset: UInt64 = 0
        if let logHandle = try? FileHandle(forWritingTo: logURL) {
            logStartOffset = (try? logHandle.seekToEnd()) ?? 0
            proc.standardOutput = logHandle
            proc.standardError = logHandle
        } else {
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
        }

        proc.terminationHandler = { [weak self] terminated in
            let status = terminated.terminationStatus
            Task { @MainActor [weak self] in
                guard let self else { return }
                let wasStopping = self.isStopping
                if self.process === terminated {
                    self.closeWatchdogPipe()
                    self.process = nil
                }
                if !wasStopping && status != 0 {
                    let message = Self.diagnoseLaunchFailure(
                        bindAddress: bindAddress,
                        exitStatus: status,
                        logURL: logURL,
                        logStartOffset: logStartOffset
                    )
                    self.lastLaunchError = message
                    onUnexpectedExit?(status, message)
                }
            }
        }

        do {
            try proc.run()
        } catch {
            closeWatchdogPipe()
            try? readHandleToClose?.close()
            throw error
        }

        // Close parent's copy of the read end so only the child holds it.
        try? readHandleToClose?.close()
        self.process = proc

        return DaemonLaunchResult(
            pid: proc.processIdentifier,
            executablePath: executableURL.path,
            bindAddress: bindAddress
        )
    }

    /// Closes the watchdog pipe, sends `SIGTERM`, waits up to `graceSeconds`,
    /// and escalates to `SIGKILL` + bounded reap wait if the daemon is still alive.
    public func stopDaemon(graceSeconds: TimeInterval = 5.0) async {
        isStopping = true
        closeWatchdogPipe()

        guard let proc = process else {
            return
        }

        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(max(0.05, graceSeconds))
            while proc.isRunning && Date() < deadline {
                try? await Task.sleep(nanoseconds: 50_000_000)
            }

            if proc.isRunning {
                let pid = proc.processIdentifier
                if pid > 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                }
                let killDeadline = Date().addingTimeInterval(1.0)
                while proc.isRunning && Date() < killDeadline {
                    try? await Task.sleep(nanoseconds: 25_000_000)
                }
            }
        }

        if self.process === proc {
            self.process = nil
        }
    }

    public static func diagnoseLaunchFailure(
        bindAddress: String,
        exitStatus: Int32,
        logURL: URL,
        logStartOffset: UInt64 = 0
    ) -> String {
        let logTail = readLogTail(url: logURL, fromOffset: logStartOffset, maxBytes: 4096)
        let logMentionsPortConflict = logTail.contains("Address already in use")
            || logTail.contains("AddrInUse")
            || logTail.contains("singleton lock")
        let portOccupied = isPortOccupied(bindAddress: bindAddress)

        if portOccupied || logMentionsPortConflict {
            return "tarfsd failed to start (exit \(exitStatus)): \(bindAddress) is already in use by another or stale tarfsd process (e.g. from another or deleted TarFS.app bundle). Stop the existing tarfsd process and retry."
        }
        return "tarfsd exited unexpectedly (status \(exitStatus)). See \(logURL.path) for details."
    }

    public static func isPortOccupied(bindAddress: String) -> Bool {
        let trimmed = bindAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let (host, port) = parseHostPort(trimmed) else { return false }

        if host.contains(":") {
            return probeIPv6(host: host, port: port)
        }
        return probeIPv4(host: host, port: port)
    }

    private static func parseHostPort(_ address: String) -> (String, UInt16)? {
        if address.hasPrefix("[") {
            guard let closeBracket = address.firstIndex(of: "]") else { return nil }
            let host = String(address[address.index(after: address.startIndex)..<closeBracket])
            let afterBracket = address[address.index(after: closeBracket)...]
            guard afterBracket.hasPrefix(":"),
                  let port = UInt16(afterBracket.dropFirst()),
                  port > 0
            else {
                return nil
            }
            return (host.isEmpty ? "::1" : host, port)
        }
        guard let colonIdx = address.lastIndex(of: ":") else { return nil }
        let hostRaw = String(address[..<colonIdx])
        let portRaw = String(address[address.index(after: colonIdx)...])
        guard let port = UInt16(portRaw), port > 0 else { return nil }
        return (hostRaw.isEmpty ? "127.0.0.1" : hostRaw, port)
    }

    private static func probeIPv4(host: String, port: UInt16) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian

        let ptonOk = host.withCString { cstr in
            inet_pton(AF_INET, cstr, &addr.sin_addr)
        }
        guard ptonOk == 1 else { return false }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return rc == 0
    }

    private static func probeIPv6(host: String, port: UInt16) -> Bool {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian

        let ptonOk = host.withCString { cstr in
            inet_pton(AF_INET6, cstr, &addr.sin6_addr)
        }
        guard ptonOk == 1 else { return false }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        return rc == 0
    }

    private static func readLogTail(url: URL, fromOffset: UInt64, maxBytes: Int) -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? handle.close() }
        let fileSize = (try? handle.seekToEnd()) ?? 0
        guard fileSize > fromOffset else { return "" }
        let tailFloor = fileSize > UInt64(maxBytes) ? fileSize - UInt64(maxBytes) : 0
        let offset = max(fromOffset, tailFloor)
        try? handle.seek(toOffset: offset)
        let data = (try? handle.readToEnd()) ?? Data()
        return String(data: data, encoding: .utf8) ?? ""
    }
}
