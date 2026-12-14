import AppKit
import Foundation
import Combine
import Network
@testable import TarFSAppCore

private func assertTrue(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

private func assertEqual<T: Equatable>(_ a: T, _ b: T, _ msg: String) {
    if a != b {
        fputs("FAIL: \(msg) (got '\(a)', expected '\(b)')\n", stderr)
        exit(1)
    }
}

private final class MockDaemonServer {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "com.tarfs.tests.mockdaemon")
    var port: UInt16 = 0
    var handler: ((String, String, [String: Any]) -> (Int, [String: Any]))?

    init() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let nwListener = try NWListener(using: params)
        self.listener = nwListener

        let sem = DispatchSemaphore(value: 0)
        var boundPort: UInt16 = 0
        nwListener.stateUpdateHandler = { state in
            if case .ready = state {
                boundPort = nwListener.port?.rawValue ?? 0
                sem.signal()
            } else if case .failed = state {
                sem.signal()
            }
        }
        nwListener.newConnectionHandler = { [weak self] conn in
            self?.handleConnection(conn)
        }
        nwListener.start(queue: queue)
        sem.wait()
        guard boundPort > 0 else {
            throw NSError(domain: "MockDaemonServer", code: 1)
        }
        self.port = boundPort
    }

    func stop() {
        listener.cancel()
    }

    private func handleConnection(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveHTTPRequest(conn: conn, buffer: Data())
    }

    private func receiveHTTPRequest(conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, _ in
            guard let self = self else {
                conn.cancel()
                return
            }
            var acc = buffer
            if let data = data {
                acc.append(data)
            }
            if let headerEnd = acc.range(of: Data("\r\n\r\n".utf8)) {
                let headerData = acc[..<headerEnd.lowerBound]
                let headerText = String(data: headerData, encoding: .utf8) ?? ""
                let headLines = headerText.components(separatedBy: "\r\n")
                var contentLength = 0
                for line in headLines {
                    let lower = line.lowercased()
                    if lower.hasPrefix("content-length:") {
                        let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                        contentLength = Int(val) ?? 0
                    }
                }
                let bodyOffset = headerEnd.upperBound
                if acc.count - bodyOffset >= contentLength || isComplete {
                    let first = headLines.first?.split(separator: " ") ?? []
                    let method = first.count >= 1 ? String(first[0]) : "GET"
                    let path = first.count >= 2 ? String(first[1]) : "/"
                    var bodyJson: [String: Any] = [:]
                    if acc.count > bodyOffset {
                        let bodyData = acc[bodyOffset...]
                        if let parsed = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any] {
                            bodyJson = parsed
                        }
                    }
                    let (status, respObj) = self.handler?(method, path, bodyJson) ?? (200, ["ok": true])
                    let jsonData = (try? JSONSerialization.data(withJSONObject: respObj)) ?? Data("{\"ok\":true}".utf8)
                    let statusText = status == 200 ? "200 OK" : "\(status) Error"
                    let header = "HTTP/1.1 \(statusText)\r\nContent-Type: application/json\r\nContent-Length: \(jsonData.count)\r\nConnection: close\r\n\r\n"
                    var payload = Data(header.utf8)
                    payload.append(jsonData)
                    conn.send(content: payload, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                    return
                }
            } else if isComplete || data == nil {
                conn.cancel()
                return
            }
            self.receiveHTTPRequest(conn: conn, buffer: acc)
        }
    }
}

private func cleanupDefaultsSuite(_ suite: String, defaults: UserDefaults) {
    defaults.removePersistentDomain(forName: suite)
    defaults.synchronize()
    let prefsURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Preferences/\(suite).plist")
    try? FileManager.default.removeItem(at: prefsURL)
}

@MainActor
private func withTempDefaultsSuite(
    _ prefix: String = "com.tarfs.app.tests",
    _ body: (UserDefaults, String) async throws -> Void
) async throws {
    let suite = "\(prefix).\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { cleanupDefaultsSuite(suite, defaults: defaults) }
    try await body(defaults, suite)
}

@MainActor
private func withTempDir(
    _ prefix: String = "tarfs_app_test",
    _ body: (URL) async throws -> Void
) async throws {
    let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("\(prefix)_\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    try await body(dir)
}

@MainActor
private func runAllTests() async throws {
    print("Running TarFSApp Automated Suite...")

    // 1. Config persistence & 0600 permissions
    let suite = "com.tarfs.app.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("tarfs_app_test_\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer {
        cleanupDefaultsSuite(suite, defaults: defaults)
        try? FileManager.default.removeItem(at: tmpDir)
    }

    let cfgURL = tmpDir.appendingPathComponent("config.json")
    defaults.set(cfgURL.path, forKey: "com.tarfs.desktop.configFilePath")
    let store = TarFSConfigStore(defaults: defaults)
    var cfg = TarFSUserConfig()
    cfg.cloudDrive.mode = .directApi
    cfg.cloudDrive.provider = "gdrive"
    cfg.cloudDrive.namespace = "TarFS"
    cfg.cloudDrive.oauthClientId = "test-desktop-client-id"
    try store.save(cfg)

    let attrs = try FileManager.default.attributesOfItem(atPath: cfgURL.path)
    let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
    assertEqual(perms & 0o777, 0o600, "config.json must have owner-only 0600 permissions")
    let loaded = store.load()
    assertEqual(loaded?.cloudDrive.oauthClientId, "test-desktop-client-id", "config roundtrip preserves oauthClientId")
    let rawCfg = try String(contentsOf: cfgURL, encoding: .utf8)
    assertTrue(!rawCfg.contains("client_secret"), "config.json must never store client_secret")
    print("  ✓ Config store persistence, 0600 permissions, and no-secret invariant")

    // Scrambled in-memory secret cache roundtrip
    let cache = TarFSKeychainHelper.ScrambledSecretCache()
    cache.set("1//refresh-token-abc", for: "cloud:gdrive:token")
    assertTrue(cache.contains(account: "cloud:gdrive:token"), "cache should contain stored account")
    assertEqual(cache.get(account: "cloud:gdrive:token"), "1//refresh-token-abc", "cache roundtrip mismatch")
    cache.remove(account: "cloud:gdrive:token")
    assertTrue(cache.get(account: "cloud:gdrive:token") == nil, "removed account should return nil")
    print("  ✓ ScrambledSecretCache roundtrip and eviction")

    // 2. ViewModel lifecycle: init -> refresh -> mount -> unmount (sync+snapshot+unmount+lock)
    let mock = try MockDaemonServer()
    defer { mock.stop() }

    var isUnlocked = false
    var isMounted = false
    var dirtyCount = 3
    var recordedCalls: [String] = []
    var failSnapshot = false
    let vaultDir = tmpDir.appendingPathComponent("vaults/UnitVault").path
    let cacheDir = tmpDir.appendingPathComponent("cache/UnitVault").path
    let mountDir = tmpDir.appendingPathComponent("mnt/UnitVault").path

    mock.handler = { method, rawPath, _ in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        recordedCalls.append("\(method) \(path)")
        if method == "GET" && path == "/api/v1/status" {
            var views: [[String: Any]] = []
            if isUnlocked {
                views.append([
                    "view_name": "main",
                    "vault_id": "vid-1",
                    "mount_point": isMounted ? mountDir : NSNull(),
                    "dirty_count": dirtyCount,
                    "conflict_count": 0,
                    "read_only": false,
                ])
            }
            return (200, [
                "ok": true,
                "data": [
                    "version": "0.1.0",
                    "unlocked": isUnlocked,
                    "vault_id": isUnlocked ? "vid-1" : "",
                    "vault_dir": isUnlocked ? vaultDir : "",
                    "views": views,
                ],
            ])
        }
        if method == "GET" && path == "/api/v1/vaults" {
            let list: [[String: Any]] = isUnlocked
                ? [["vault_id": "vid-1", "vault_dir": vaultDir, "cache_root": cacheDir]]
                : []
            return (200, ["ok": true, "data": list])
        }
        if method == "POST" && path == "/api/v1/vaults/init" {
            isUnlocked = true
            return (200, ["ok": true, "data": ["vault_id": "vid-1"]])
        }
        if method == "POST" && path == "/api/v1/views/main/mount" {
            isMounted = true
            return (200, ["ok": true, "data": ["view_name": "main", "mount_point": mountDir]])
        }
        if method == "POST" && path == "/api/v1/views/main/sync" {
            return (200, ["ok": true, "data": ["synced": true, "dirty_count": dirtyCount, "conflict_count": 0]])
        }
        if method == "POST" && path == "/api/v1/views/main/snapshot" {
            if failSnapshot {
                return (400, ["ok": false, "error": "Snapshot upload failed"])
            }
            dirtyCount = 0
            return (200, ["ok": true, "data": ["files_committed": 3]])
        }
        if method == "POST" && path == "/api/v1/views/main/unmount" {
            isMounted = false
            return (200, ["ok": true, "data": ["unmounted": true]])
        }
        if method == "POST" && path == "/api/v1/vaults/lock" {
            isUnlocked = false
            return (200, ["ok": true, "data": ["locked": true]])
        }
        if method == "POST" && path == "/api/v1/cloud/config" {
            return (200, ["ok": true, "data": ["configured": true]])
        }
        if method == "POST" && path == "/api/v1/cloud/test" {
            return (400, ["ok": false, "error": "Google Drive authentication failed (HTTP 401)"])
        }
        return (200, ["ok": true])
    }

    let vm = TarFSAppViewModel(configStore: store)
    vm.daemonAddress = "http://127.0.0.1:\(mock.port)"

    let initOk = await vm.initVault(vaultDir: vaultDir, cacheDir: cacheDir, passphrase: "secret")
    assertTrue(initOk, "initVault should succeed")
    assertTrue(vm.discoveredVaults.first?.isUnlocked == true, "discoveredVaults must reflect unlocked state after initVault")
    assertTrue(vm.discoveredVaults.first?.isMounted == false, "discoveredVaults must not be mounted yet after initVault")

    let mountOk = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(mountOk, "mountView should succeed")
    assertTrue(vm.discoveredVaults.first?.isMounted == true, "discoveredVaults must update to mounted immediately after mountView")
    print("  ✓ ViewModel init -> refreshStatus -> mount updates discoveredVaults")

    // Memory-growth regression: identical poll results must not re-fire @Published subscribers
    // (each fire rebuilds AppKit panels and leaks AppKit KVO bookkeeping every 3s poll).
    await vm.refreshStatus()
    var pollFires = (views: 0, discovered: 0, detached: 0, connected: 0, statusText: 0)
    let pollSinks = [
        vm.$views.dropFirst().sink { _ in pollFires.views += 1 },
        vm.$discoveredVaults.dropFirst().sink { _ in pollFires.discovered += 1 },
        vm.$detachedMounts.dropFirst().sink { _ in pollFires.detached += 1 },
        vm.$daemonConnected.dropFirst().sink { _ in pollFires.connected += 1 },
        vm.$daemonStatusText.dropFirst().sink { _ in pollFires.statusText += 1 },
    ]
    for _ in 0..<5 { await vm.refreshStatus() }
    assertEqual(pollFires.views, 0, "unchanged poll must not republish views")
    assertEqual(pollFires.discovered, 0, "unchanged poll must not republish discoveredVaults")
    assertEqual(pollFires.detached, 0, "unchanged poll must not republish detachedMounts")
    assertEqual(pollFires.connected, 0, "unchanged poll must not republish daemonConnected")
    assertEqual(pollFires.statusText, 0, "unchanged poll must not republish daemonStatusText")
    pollSinks.forEach { $0.cancel() }
    print("  ✓ Unchanged status polls do not republish @Published state")

    // Snapshot failure auto-stashes encrypted locally, unmounts, and locks with status notice
    failSnapshot = true
    recordedCalls.removeAll()
    let stashedUnmountOk = await vm.unmountView(viewName: "main")
    assertTrue(stashedUnmountOk, "unmountView should auto-stash and unmount when snapshot fails")
    assertTrue(recordedCalls.contains("POST /api/v1/views/main/unmount"), "unmount with stash_if_dirty must run if snapshot failed")
    assertTrue(recordedCalls.contains("POST /api/v1/vaults/lock"), "lock should run after auto-stash unmount")
    assertTrue(vm.lastMessage.contains("stashed"), "status notice must report local encrypted stash")

    // Re-unlock & re-mount for clean unmount test (sync -> snapshot -> unmount -> lock)
    _ = await vm.unlockVault(vaultDir: vaultDir, cacheDir: cacheDir, passphrase: "secret")
    _ = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    failSnapshot = false
    recordedCalls.removeAll()
    let unmountOk = await vm.unmountView(viewName: "main")
    assertTrue(unmountOk, "unmountView should succeed")
    let syncIdx = recordedCalls.firstIndex(of: "POST /api/v1/views/main/sync")
    let snapIdx = recordedCalls.firstIndex(of: "POST /api/v1/views/main/snapshot")
    let unmIdx = recordedCalls.firstIndex(of: "POST /api/v1/views/main/unmount")
    let lockIdx = recordedCalls.firstIndex(of: "POST /api/v1/vaults/lock")
    assertTrue(syncIdx != nil && snapIdx != nil && unmIdx != nil && lockIdx != nil, "unmountView must run sync, snapshot, unmount, lock; got \(recordedCalls)")
    assertTrue(syncIdx! < snapIdx! && snapIdx! < unmIdx! && unmIdx! < lockIdx!, "unmountView order mismatch: \(recordedCalls)")
    assertTrue(vm.discoveredVaults.allSatisfy { !$0.isMounted && !$0.isUnlocked }, "vault must be unmounted and locked after unmountView")
    print("  ✓ ViewModel unmountView seals dirty data (sync -> snapshot -> unmount -> lock)")

    // Cloud test 4xx error is not masked as "Daemon unreachable"
    let (cloudOk, cloudMsg) = await vm.testCloudDriveConnection(apiToken: "ya29.expired")
    assertTrue(!cloudOk, "cloud test should fail with 401")
    assertTrue(cloudMsg.contains("Google Drive authentication failed"), "cloud error should surface server message: \(cloudMsg)")
    assertTrue(!cloudMsg.hasPrefix("Daemon unreachable:"), "4xx error must not be prefixed with Daemon unreachable: \(cloudMsg)")
    print("  ✓ ViewModel cloud test surfaces HTTP 4xx error cleanly")

    // Concurrent syncMount is blocked while an operation is already in progress
    recordedCalls.removeAll()
    vm.isBusy = true
    vm.activeOperation = "Mock operation in progress"
    await vm.syncMount(viewName: "main")
    assertTrue(!recordedCalls.contains("POST /api/v1/views/main/sync"), "syncMount must not fire while isBusy is true")
    vm.isBusy = false
    vm.activeOperation = nil
    print("  ✓ ViewModel blocks overlapping syncMount while busy")

    // 2b. Async task submission + progress polling updates activeProgress / activeOperation
    var compactPollCount = 0
    var backupCancelled = false
    var reattachPollCount = 0
    var reattachActiveOnServer = false
    let prevHandler = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        recordedCalls.append("\(method) \(path)")
        if method == "POST" && path == "/api/v1/views/main/compact" {
            compactPollCount = 0
            return (202, [
                "ok": true,
                "data": [
                    "task_id": "task-compact-1",
                    "kind": "compact",
                    "status": "running",
                    "progress_pct": 10,
                    "stage": "Preparing compaction…",
                ],
            ])
        }
        if method == "GET" && path == "/api/v1/tasks/task-compact-1" {
            compactPollCount += 1
            if compactPollCount == 1 {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-compact-1",
                        "kind": "compact",
                        "status": "running",
                        "progress_pct": 45,
                        "stage": "Rewriting delta pack (45%)",
                    ],
                ])
            }
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-compact-1",
                    "kind": "compact",
                    "status": "succeeded",
                    "progress_pct": 100,
                    "stage": "Compaction complete",
                    "result": ["compacted": true],
                ],
            ])
        }
        if method == "POST" && path == "/api/v1/views/main/backup" {
            backupCancelled = false
            return (202, [
                "ok": true,
                "data": [
                    "task_id": "task-backup-1",
                    "kind": "backup",
                    "status": "running",
                    "progress_pct": 20,
                    "stage": "Starting backup…",
                ],
            ])
        }
        if method == "GET" && path == "/api/v1/tasks/task-backup-1" {
            if backupCancelled {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-backup-1",
                        "kind": "backup",
                        "status": "cancelled",
                        "progress_pct": 30,
                        "stage": "Cancelled",
                        "error": "Operation cancelled by user",
                    ],
                ])
            }
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-backup-1",
                    "kind": "backup",
                    "status": "running",
                    "progress_pct": 30,
                    "stage": "Uploading backup…",
                ],
            ])
        }
        if method == "POST" && path == "/api/v1/tasks/task-backup-1/cancel" {
            backupCancelled = true
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-backup-1",
                    "kind": "backup",
                    "status": "cancelled",
                    "progress_pct": 30,
                    "stage": "Cancelling",
                ],
            ])
        }
        if method == "GET" && path == "/api/v1/tasks" {
            if reattachActiveOnServer {
                return (200, [
                    "ok": true,
                    "data": [[
                        "task_id": "task-reattach-1",
                        "kind": "snapshot",
                        "status": "running",
                        "progress_pct": 60,
                        "stage": "Uploading layer to cloud…",
                    ]],
                ])
            }
            return (200, ["ok": true, "data": []])
        }
        if method == "GET" && path == "/api/v1/tasks/task-reattach-1" {
            reattachPollCount += 1
            if reattachPollCount >= 1 {
                reattachActiveOnServer = false
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-reattach-1",
                        "kind": "snapshot",
                        "status": "succeeded",
                        "progress_pct": 100,
                        "stage": "Snapshot complete",
                        "result": [:],
                    ],
                ])
            }
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-reattach-1",
                    "kind": "snapshot",
                    "status": "running",
                    "progress_pct": 60,
                    "stage": "Uploading layer to cloud…",
                ],
            ])
        }
        return prevHandler?(method, rawPath, body) ?? (200, ["ok": true])
    }

    var observedProgress: [Double] = []
    var observedOps: [String] = []
    let progCancellable = vm.$activeProgress
        .compactMap { $0 }
        .sink { observedProgress.append($0) }
    let opCancellable = vm.$activeOperation
        .compactMap { $0 }
        .sink { observedOps.append($0) }

    await vm.compactView(viewName: "main")
    progCancellable.cancel()
    opCancellable.cancel()
    assertTrue(observedProgress.contains(45.0), "expected activeProgress to record 45.0, got \(observedProgress)")
    assertTrue(observedOps.contains("Rewriting delta pack (45%)"), "expected activeOperation to record stage, got \(observedOps)")
    assertTrue(vm.activeProgress == nil && !vm.isBusy, "expected activeProgress and isBusy to clear on completion")
    print("  ✓ Async task submission + polling updates activeProgress and activeOperation")

    // Cancel active task sends POST /api/v1/tasks/:id/cancel
    recordedCalls.removeAll()
    let backupTask = Task { @MainActor in
        await vm.createBackup(viewName: "main", destination: tmpDir.appendingPathComponent("bak.tarfs").path)
    }
    for _ in 0..<20 {
        if vm.activeTaskId == "task-backup-1" { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(vm.activeTaskId, "task-backup-1", "expected activeTaskId to be set while backup task runs")
    await vm.cancelActiveTask()
    await backupTask.value
    assertTrue(recordedCalls.contains("POST /api/v1/tasks/task-backup-1/cancel"), "cancelActiveTask must POST /api/v1/tasks/:id/cancel; got \(recordedCalls)")
    assertTrue(vm.lastMessage.lowercased().contains("cancel"), "expected cancellation feedback, got: \(vm.lastMessage)")
    print("  ✓ Cancel button sends POST /api/v1/tasks/:id/cancel and stops task cleanly")

    // Reconnect picks up in-flight daemon task via GET /api/v1/tasks
    reattachActiveOnServer = true
    reattachPollCount = 0
    await vm.reattachRunningTasks()
    assertEqual(vm.activeTaskId, "task-reattach-1", "expected reattachRunningTasks to pick up task-reattach-1")
    assertEqual(vm.activeProgress, 60.0, "expected reattachRunningTasks to set activeProgress=60")
    assertEqual(vm.activeOperation, "Uploading layer to cloud…", "expected reattachRunningTasks to set activeOperation")
    assertTrue(vm.isBusy, "expected isBusy=true while reattached task runs")
    for _ in 0..<20 {
        if !vm.isBusy { break }
        try? await Task.sleep(nanoseconds: 100_000_000)
    }
    assertTrue(!vm.isBusy && vm.activeTaskId == nil, "expected reattached task poll to finish and clear busy state")
    print("  ✓ Reconnect picks up in-flight daemon task via GET /api/v1/tasks")

    // S4-UI-7: Cancel request failure keeps Cancel retryable & surfaces error
    var cancelAttempts = 0
    var sheetCancelReceived = false
    let prevHandler2 = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        if method == "POST" && path == "/api/v1/tasks/task-backup-1/cancel" {
            cancelAttempts += 1
            if cancelAttempts == 1 {
                recordedCalls.append("\(method) \(path) (500)")
                return (500, ["ok": false, "error": "temporary cancel failure"])
            }
        }
        if method == "POST" && path == "/api/v1/views/main/mount" && rawPath.contains("async=true") {
            recordedCalls.append("\(method) \(path)")
            return (202, [
                "ok": true,
                "data": [
                    "task_id": "task-sheet-cancel-1",
                    "kind": "mount",
                    "status": "running",
                    "progress_pct": 25,
                    "stage": "Downloading layer…",
                ],
            ])
        }
        if method == "GET" && path == "/api/v1/tasks/task-sheet-cancel-1" {
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-sheet-cancel-1",
                    "kind": "mount",
                    "status": sheetCancelReceived ? "cancelled" : "running",
                    "progress_pct": 25,
                    "stage": sheetCancelReceived ? "Cancelled" : "Downloading layer…",
                    "error": (sheetCancelReceived ? "Cancelled by user" : NSNull()) as Any,
                ],
            ])
        }
        if method == "POST" && path == "/api/v1/tasks/task-sheet-cancel-1/cancel" {
            recordedCalls.append("\(method) \(path)")
            sheetCancelReceived = true
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-sheet-cancel-1",
                    "kind": "mount",
                    "status": "cancelled",
                    "progress_pct": 25,
                    "stage": "Cancelled",
                ],
            ])
        }
        return prevHandler2?(method, rawPath, body) ?? (200, ["ok": true])
    }

    backupCancelled = false
    let retryBackupTask = Task { @MainActor in
        await vm.createBackup(viewName: "main", destination: tmpDir.appendingPathComponent("bak2.tarfs").path)
    }
    for _ in 0..<20 {
        if vm.activeTaskId == "task-backup-1" { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(vm.activeTaskId, "task-backup-1", "expected activeTaskId for cancel retry test")
    await vm.cancelActiveTask()
    assertTrue(vm.lastError, "failed cancel request must set lastError=true")
    assertTrue(vm.lastMessage.contains("temporary cancel failure"), "failed cancel error must be visible: \(vm.lastMessage)")
    assertTrue(vm.activeTaskCancellable, "activeTaskCancellable must remain true so user can retry")
    await vm.cancelActiveTask()
    await retryBackupTask.value
    assertEqual(cancelAttempts, 2, "expected retry to send second cancel request")
    print("  ✓ Failed cancel request remains visible and retryable")

    // S4-UI-7: Mount sheet cancelTapped() delivers daemon cancel despite immediate polling cancel & sheet teardown
    _ = NSApplication.shared
    recordedCalls.removeAll()
    let dummyVault = DiscoveredVaultItem(
        id: vaultDir,
        vaultDir: vaultDir,
        name: "UnitVault",
        savedConfig: nil,
        liveVault: nil,
        mountedViews: []
    )
    var sheet: TarFSVaultAuthSheetController? = TarFSVaultAuthSheetController(viewModel: vm, vaultItem: dummyVault)
    _ = sheet?.window
    let mountPollTask = Task { @MainActor in
        _ = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    }
    for _ in 0..<20 {
        if vm.activeTaskId == "task-sheet-cancel-1" { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(vm.activeTaskId, "task-sheet-cancel-1", "expected activeTaskId=task-sheet-cancel-1 before sheet cancel")
    sheet?.cancelTapped()
    sheet = nil
    mountPollTask.cancel()
    for _ in 0..<20 {
        if sheetCancelReceived { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertTrue(sheetCancelReceived, "Mount sheet cancelTapped() must deliver POST /api/v1/tasks/task-sheet-cancel-1/cancel despite immediate sheet teardown; calls=\(recordedCalls)")
    _ = await mountPollTask.value
    for _ in 0..<20 {
        if !vm.isBusy && vm.activeTaskId == nil { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertTrue(!vm.isBusy && vm.activeTaskId == nil, "expected handoff poll to observe cancelled state and clear busy")
    print("  ✓ Mount sheet cancelTapped() delivers daemon cancel despite immediate teardown")

    // Sheet-level cancellation failure (Ordering 1: cancel fails AFTER polling task unwinds & runs endOperation())
    var sheetFailCancelAttempts = 0
    sheetCancelReceived = false
    let prevHandler3 = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        if method == "POST" && path == "/api/v1/tasks/task-sheet-cancel-1/cancel" {
            sheetFailCancelAttempts += 1
            if sheetFailCancelAttempts == 1 {
                recordedCalls.append("\(method) \(path) (500)")
                return (500, ["ok": false, "error": "temporary sheet cancel error"])
            }
        }
        return prevHandler3?(method, rawPath, body) ?? (200, ["ok": true])
    }

    recordedCalls.removeAll()
    var failSheet: TarFSVaultAuthSheetController? = TarFSVaultAuthSheetController(viewModel: vm, vaultItem: dummyVault)
    _ = failSheet?.window
    let failMountTask = Task { @MainActor in
        _ = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    }
    for _ in 0..<20 {
        if vm.activeTaskId == "task-sheet-cancel-1" { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(vm.activeTaskId, "task-sheet-cancel-1", "expected activeTaskId before sheet cancel failure test")
    failMountTask.cancel()
    _ = await failMountTask.value
    failSheet?.cancelTapped()
    failSheet = nil

    for _ in 0..<20 {
        if sheetFailCancelAttempts >= 1 && vm.lastError { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(sheetFailCancelAttempts, 1, "expected first sheet cancel attempt (ordering 1)")
    assertTrue(vm.lastError && vm.lastMessage.contains("temporary sheet cancel error"), "expected failed sheet cancel error to remain visible: \(vm.lastMessage)")
    assertTrue(vm.isBusy && vm.activeTaskId == "task-sheet-cancel-1" && vm.activeTaskCancellable, "expected background tracking + Cancel retry path after failed sheet cancel (ordering 1)")

    await vm.cancelActiveTask()
    for _ in 0..<20 {
        if !vm.isBusy && vm.activeTaskId == nil { break }
        try? await Task.sleep(nanoseconds: 100_000_000)
    }
    assertEqual(sheetFailCancelAttempts, 2, "expected retry after failed sheet cancel to send second cancel request (ordering 1)")
    assertTrue(sheetCancelReceived && !vm.isBusy && vm.activeTaskId == nil, "expected retry to cancel daemon task and clear busy state (ordering 1)")
    print("  ✓ Sheet cancellation failure after polling teardown preserves top-bar tracking & retry path")

    // Sheet-level cancellation failure (Ordering 2: cancel fails BEFORE polling task unwinds & runs endOperation())
    sheetFailCancelAttempts = 0
    sheetCancelReceived = false
    recordedCalls.removeAll()
    var raceSheet: TarFSVaultAuthSheetController? = TarFSVaultAuthSheetController(viewModel: vm, vaultItem: dummyVault)
    _ = raceSheet?.window
    let raceMountTask = Task { @MainActor in
        _ = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    }
    for _ in 0..<20 {
        if vm.activeTaskId == "task-sheet-cancel-1" { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(vm.activeTaskId, "task-sheet-cancel-1", "expected activeTaskId before ordering 2 test")
    // Trigger sheet cancelTapped() and let the 500 response arrive BEFORE raceMountTask unwinds
    raceSheet?.cancelTapped()
    raceSheet = nil
    for _ in 0..<20 {
        if sheetFailCancelAttempts >= 1 && vm.lastError { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertEqual(sheetFailCancelAttempts, 1, "expected first cancel attempt to fail before polling task unwinds")
    // Now unwind raceMountTask so its defer { endOperation() } runs AFTER handleCancelFailure
    raceMountTask.cancel()
    _ = await raceMountTask.value
    assertTrue(vm.lastError && vm.lastMessage.contains("temporary sheet cancel error"), "endOperation() must not clear failed cancel error banner: \(vm.lastMessage)")
    assertTrue(vm.isBusy && vm.activeTaskId == "task-sheet-cancel-1" && vm.activeTaskCancellable, "endOperation() must hand off polling and preserve activeTaskId + activeTaskCancellable")

    await vm.cancelActiveTask()
    for _ in 0..<20 {
        if !vm.isBusy && vm.activeTaskId == nil { break }
        try? await Task.sleep(nanoseconds: 100_000_000)
    }
    assertEqual(sheetFailCancelAttempts, 2, "expected retry in ordering 2 to send second cancel request")
    assertTrue(sheetCancelReceived && !vm.isBusy && vm.activeTaskId == nil, "expected retry in ordering 2 to cancel daemon task and clear busy state")
    print("  ✓ Sheet cancellation failure before polling teardown hands off tracking & preserves retry path")

    // Transient GET /api/v1/tasks/:id 5xx error retains task tracking & Cancel control, exposes status-unavailable state, and recovers
    var transientPollStep = 0
    let prevHandler4 = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        if method == "GET" && path == "/api/v1/tasks/task-sheet-cancel-1" {
            transientPollStep += 1
            if transientPollStep == 1 {
                return (503, ["ok": false, "error": "temporary status gateway timeout"])
            }
            if transientPollStep == 2 {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-sheet-cancel-1",
                        "kind": "mount",
                        "status": "running",
                        "progress_pct": 80,
                        "stage": "Verifying mount projection…",
                    ],
                ])
            }
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-sheet-cancel-1",
                    "kind": "mount",
                    "status": "succeeded",
                    "progress_pct": 100,
                    "stage": "Mounted",
                    "result": [:],
                ],
            ])
        }
        return prevHandler4?(method, rawPath, body) ?? (200, ["ok": true])
    }

    var observedUnavailableOps: [String] = []
    let unavailableCancellable = vm.$activeOperation
        .compactMap { $0 }
        .sink { observedUnavailableOps.append($0) }

    let transientMountTask = Task { @MainActor in
        await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    }
    for _ in 0..<25 {
        if transientPollStep >= 1 && vm.activeOperation?.contains("Task status unavailable") == true {
            break
        }
        try? await Task.sleep(nanoseconds: 40_000_000)
    }
    assertTrue(vm.isBusy && vm.activeTaskId == "task-sheet-cancel-1" && vm.activeTaskCancellable, "transient 503 on task status must retain activeTaskId and Cancel control")
    assertTrue(vm.lastError && vm.lastMessage.contains("Task status unavailable"), "transient 503 must expose status unavailable feedback: \(vm.lastMessage)")

    let transientMountOk = await transientMountTask.value
    unavailableCancellable.cancel()
    assertTrue(transientMountOk, "mountView should succeed after transient task-status 503 recovers")
    assertTrue(observedUnavailableOps.contains(where: { $0.contains("Task status unavailable") }), "expected activeOperation to surface status unavailable state, got \(observedUnavailableOps)")
    assertTrue(observedUnavailableOps.contains("Verifying mount projection…"), "expected polling to recover to running stage after 503, got \(observedUnavailableOps)")
    assertTrue(!vm.isBusy && vm.activeTaskId == nil && !vm.lastError, "expected busy/error state to clear after recovery and terminal completion")
    print("  ✓ Transient task-status error retains tracking & Cancel control, exposes status-unavailable state, and recovers")

    // S4-UI-8: Permanent 401/403 task-status error stops automatic rapid retries, retains task ID, and supports Retry Status & Cancel
    var perm4xxPolls = 0
    var allowPerm4xxRecovery = false
    var perm4xxStatusCode = 403
    let prevHandler5 = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        if method == "GET" && path == "/api/v1/tasks/task-sheet-cancel-1" {
            perm4xxPolls += 1
            if !allowPerm4xxRecovery {
                return (perm4xxStatusCode, ["ok": false, "error": "authorization rejected"])
            }
            return (200, [
                "ok": true,
                "data": [
                    "task_id": "task-sheet-cancel-1",
                    "kind": "mount",
                    "status": "succeeded",
                    "progress_pct": 100,
                    "stage": "Mounted",
                    "result": [:],
                ],
            ])
        }
        return prevHandler5?(method, rawPath, body) ?? (200, ["ok": true])
    }

    let perm403Ok = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(!perm403Ok, "mountView should return false when poll pauses on permanent 403")
    assertEqual(perm4xxPolls, 1, "expected exactly 1 status poll on permanent 403")
    assertTrue(vm.isBusy && vm.activeTaskId == "task-sheet-cancel-1" && vm.activeTaskCancellable && vm.activeTaskPollPaused, "permanent 403 must retain task ID, keep Cancel & Retry Status active, and mark poll paused")
    assertTrue(vm.lastError && vm.lastMessage.contains("HTTP 403"), "permanent 403 must surface actionable HTTP 403 status-unavailable message: \(vm.lastMessage)")

    // Wait >1.1s (more than two 500ms poll intervals) to prove automatic rapid retries are stopped
    try? await Task.sleep(nanoseconds: 1_100_000_000)
    assertEqual(perm4xxPolls, 1, "permanent 403 must NOT automatically retry every 500ms")

    // Manual Retry Status resumes polling and completes once 403 is resolved
    allowPerm4xxRecovery = true
    await vm.retryActiveTaskPoll()
    for _ in 0..<20 {
        if !vm.isBusy && vm.activeTaskId == nil { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertTrue(perm4xxPolls >= 2, "retryActiveTaskPoll() must issue a new status poll")
    assertTrue(!vm.isBusy && vm.activeTaskId == nil && !vm.activeTaskPollPaused && !vm.lastError, "retryActiveTaskPoll() should complete task and clear paused/busy state")

    // Also verify Cancel works directly from paused permanent 401 state
    perm4xxPolls = 0
    allowPerm4xxRecovery = false
    perm4xxStatusCode = 401
    sheetCancelReceived = false
    let perm401Ok = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(!perm401Ok && vm.activeTaskPollPaused && vm.activeTaskId == "task-sheet-cancel-1", "expected paused state on 401")
    await vm.cancelActiveTask()
    assertTrue(sheetCancelReceived, "cancelActiveTask() from paused 401 state must send POST /api/v1/tasks/:id/cancel")
    assertTrue(!vm.isBusy && vm.activeTaskId == nil && !vm.activeTaskPollPaused, "successful cancel from paused 401 state must clear busy/paused state")
    print("  ✓ Permanent 401/403 task-status error stops rapid retries, retains task ID, and supports Retry Status & Cancel")

    // S4-UI-9: Permanent URL-session errors (untrusted certificate, malformed URL) pause polling while transient connection errors auto-recover
    assertTrue(
        TarFSAppViewModel.isRetryableTaskPollError(NSError(domain: NSURLErrorDomain, code: NSURLErrorNetworkConnectionLost)),
        "NSURLErrorNetworkConnectionLost must be retryable"
    )
    assertTrue(
        TarFSAppViewModel.isRetryableTaskPollError(NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut)),
        "NSURLErrorTimedOut must be retryable"
    )
    assertTrue(
        !TarFSAppViewModel.isRetryableTaskPollError(NSError(domain: NSURLErrorDomain, code: NSURLErrorServerCertificateUntrusted)),
        "NSURLErrorServerCertificateUntrusted must NOT be retryable"
    )
    assertTrue(
        !TarFSAppViewModel.isRetryableTaskPollError(NSError(domain: NSURLErrorDomain, code: NSURLErrorBadURL)),
        "NSURLErrorBadURL must NOT be retryable"
    )

    // 1) Untrusted certificate pauses automatic rapid retries, retains task ID, and recovers via Retry Status
    var urlOverrideCalls = 0
    var urlOverrideError: NSError? = NSError(
        domain: NSURLErrorDomain,
        code: NSURLErrorServerCertificateUntrusted,
        userInfo: [NSLocalizedDescriptionKey: "The certificate for this server is invalid."]
    )
    vm.taskStatusRequestOverride = { taskId in
        urlOverrideCalls += 1
        if let err = urlOverrideError {
            throw err
        }
        return [
            "ok": true,
            "data": [
                "task_id": taskId,
                "kind": "mount",
                "status": "succeeded",
                "progress_pct": 100,
                "stage": "Mounted",
                "result": [:],
            ],
        ]
    }
    defer { vm.taskStatusRequestOverride = nil }

    let certUntrustedOk = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(!certUntrustedOk, "mountView should pause and return false on untrusted certificate")
    assertEqual(urlOverrideCalls, 1, "expected 1 status poll on untrusted certificate")
    assertTrue(vm.isBusy && vm.activeTaskId == "task-sheet-cancel-1" && vm.activeTaskCancellable && vm.activeTaskPollPaused, "untrusted certificate must pause polling and retain task ID + Retry Status/Cancel")
    assertTrue(vm.lastError && vm.lastMessage.contains("\(NSURLErrorServerCertificateUntrusted)"), "untrusted certificate error must be surfaced in status message: \(vm.lastMessage)")

    try? await Task.sleep(nanoseconds: 1_100_000_000)
    assertEqual(urlOverrideCalls, 1, "untrusted certificate must NOT automatically retry every 500ms")

    urlOverrideError = nil
    await vm.retryActiveTaskPoll()
    for _ in 0..<20 {
        if !vm.isBusy && vm.activeTaskId == nil { break }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }
    assertTrue(!vm.isBusy && vm.activeTaskId == nil && !vm.activeTaskPollPaused && !vm.lastError, "retryActiveTaskPoll() after certificate trust fix must complete task")

    // 2) Malformed URL pauses automatic rapid retries and supports Cancel
    urlOverrideCalls = 0
    urlOverrideError = NSError(
        domain: NSURLErrorDomain,
        code: NSURLErrorBadURL,
        userInfo: [NSLocalizedDescriptionKey: " unsupported/malformed URL"]
    )
    sheetCancelReceived = false
    let badUrlOk = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(!badUrlOk && vm.activeTaskPollPaused && vm.activeTaskId == "task-sheet-cancel-1", "malformed URL must pause task polling")
    await vm.cancelActiveTask()
    assertTrue(sheetCancelReceived && !vm.isBusy && vm.activeTaskId == nil && !vm.activeTaskPollPaused, "Cancel from paused malformed-URL state must cancel task and clear busy state")

    // 3) Transient connection loss (NSURLErrorNetworkConnectionLost) automatically retries and recovers
    urlOverrideCalls = 0
    vm.taskStatusRequestOverride = { taskId in
        urlOverrideCalls += 1
        if urlOverrideCalls == 1 {
            throw NSError(
                domain: NSURLErrorDomain,
                code: NSURLErrorNetworkConnectionLost,
                userInfo: [NSLocalizedDescriptionKey: "The network connection was lost."]
            )
        }
        return [
            "ok": true,
            "data": [
                "task_id": taskId,
                "kind": "mount",
                "status": "succeeded",
                "progress_pct": 100,
                "stage": "Mounted",
                "result": [:],
            ],
        ]
    }
    let transientConnOk = await vm.mountView(viewName: "main", mountPoint: mountDir, backend: .projection, readOnly: false, vaultId: "vid-1")
    assertTrue(transientConnOk, "transient NSURLErrorNetworkConnectionLost must auto-retry and succeed")
    assertEqual(urlOverrideCalls, 2, "expected 2 polls for transient connection loss recovery")
    assertTrue(!vm.isBusy && vm.activeTaskId == nil && !vm.activeTaskPollPaused, "expected clean completion after transient connection recovery")
    vm.taskStatusRequestOverride = nil
    print("  ✓ Permanent URL-session errors (untrusted cert, bad URL) pause polling while transient connection errors auto-recover")

    // Live-only Mode A TarFS/<vault>/ discovery, defaultMountPoint ($HOME/TarFS/<vault>-<view>), and Cloud Drive unmount-all gate
    let modeASyncBase = tmpDir.appendingPathComponent("SyncBase", isDirectory: true)
    let modeAVault = modeASyncBase.appendingPathComponent("TarFS/LiveVaultA", isDirectory: true)
    let legacyUnnestedVault = modeASyncBase.appendingPathComponent("OldVaultB", isDirectory: true)
    try FileManager.default.createDirectory(at: modeAVault, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: legacyUnnestedVault, withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: modeAVault.appendingPathComponent("tarfs.vault").path, contents: Data())
    FileManager.default.createFile(atPath: legacyUnnestedVault.appendingPathComponent("tarfs.vault").path, contents: Data())

    vm.userConfig.cloudDrive.mode = .syncFolder
    vm.userConfig.cloudDrive.syncFolderPath = modeASyncBase.path
    vm.upsertSavedVault(SavedVaultConfig(
        vaultId: "stale-id",
        vaultDir: tmpDir.appendingPathComponent("NonExistentStaleVault").path,
        cacheDir: cacheDir,
        mountPoint: mountDir
    ))
    vm.clearSessionVaultDiscovery()
    assertTrue(vm.discoveredVaults.contains(where: { $0.name == "LiveVaultA" }), "Mode A must discover <syncFolderPath>/TarFS/<vault>/tarfs.vault")
    assertTrue(!vm.discoveredVaults.contains(where: { $0.name == "OldVaultB" }), "Mode A must only scan under <syncFolderPath>/TarFS/")
    assertTrue(!vm.discoveredVaults.contains(where: { $0.name == "NonExistentStaleVault" }), "userConfig.vaults must NOT populate discoveredVaults")

    let homePath = FileManager.default.homeDirectoryForCurrentUser.path
    assertEqual(
        vm.defaultMountPoint(forVaultDir: modeAVault.path, viewName: "tickets"),
        "\(homePath)/TarFS/LiveVaultA-tickets",
        "defaultMountPoint must follow $HOME/TarFS/<vault>-<view>"
    )

    // Unmount-all gate: blocked when mounted & mode/provider/target changes; allowed for same-target credential re-auth
    vm.views = [DaemonViewSummary(id: "main", viewName: "main", vaultId: "vid-1", mountPoint: mountDir, mountId: nil, backend: "projection", dirtyCount: 0, conflictCount: 0, readOnly: false)]
    var candModeB = vm.userConfig.cloudDrive
    candModeB.mode = .directApi
    candModeB.provider = "gdrive"
    assertTrue(vm.requiresUnmountBeforeCloudChange(newConfig: candModeB), "switching Mode A -> Mode B while mounted must require unmount all")
    let candSameTarget = vm.userConfig.cloudDrive
    assertTrue(!vm.requiresUnmountBeforeCloudChange(newConfig: candSameTarget), "same mode/target while mounted must be permitted for credential re-auth")
    vm.views = []
    assertTrue(!vm.requiresUnmountBeforeCloudChange(newConfig: candModeB), "switching modes when unmounted must be allowed")
    print("  ✓ Live-only TarFS/<vault>/ discovery, $HOME/TarFS/<vault>-<view> mount points, and Cloud Drive unmount-all gate")

    // S4-UI-10: S3 s3Prefix is mapped to effective daemon namespace for config, discovery, and reconfiguration gate
    var capturedCloudConfigNamespace: String?
    var capturedVaultDiscoveryQuery: String?
    let prevHandler6 = mock.handler
    mock.handler = { method, rawPath, body in
        let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
        if method == "POST" && path == "/api/v1/cloud/config" {
            capturedCloudConfigNamespace = body["namespace"] as? String
            return (200, ["ok": true, "data": ["provider": "s3", "namespace": capturedCloudConfigNamespace ?? ""]])
        }
        if method == "GET" && path == "/api/v1/cloud/vaults" {
            capturedVaultDiscoveryQuery = rawPath
            return (200, ["ok": true, "data": ["vaults": ["S3TeamVault"]]])
        }
        return prevHandler6?(method, rawPath, body) ?? (200, ["ok": true])
    }

    vm.userConfig.cloudDrive.mode = .directApi
    vm.userConfig.cloudDrive.provider = "s3"
    vm.userConfig.cloudDrive.namespace = "TarFS"
    vm.userConfig.cloudDrive.s3Endpoint = "https://s3.example.com"
    vm.userConfig.cloudDrive.s3Region = "us-west-2"
    vm.userConfig.cloudDrive.s3Bucket = "my-tarfs-bucket"
    vm.userConfig.cloudDrive.s3Prefix = "/custom-team/vaults/"
    vm.userConfig.cloudDrive.s3AccessKeyId = "AKIAEXAMPLE"

    vm.daemonAddress = "http://127.0.0.1:\(mock.port)"
    let (s3CfgOk, s3CfgMsg) = await vm.configureCloudDriveOnDaemon(s3SecretKey: "s3-secret-key")
    assertTrue(s3CfgOk, "configureCloudDriveOnDaemon should succeed for S3: \(s3CfgMsg)")
    assertEqual(capturedCloudConfigNamespace, "custom-team/vaults", "S3 s3Prefix must be sent as effective daemon namespace")

    await vm.scanForVaults()
    assertEqual(capturedVaultDiscoveryQuery, "/api/v1/cloud/vaults?namespace=custom-team/vaults", "scanForVaults must query effective S3 prefix namespace")
    assertTrue(vm.discoveredVaults.contains(where: { $0.name == "S3TeamVault" }), "S3TeamVault should appear in live discoveredVaults")

    vm.views = [DaemonViewSummary(id: "main", viewName: "main", vaultId: "vid-1", mountPoint: mountDir, mountId: nil, backend: "projection", dirtyCount: 0, conflictCount: 0, readOnly: false)]
    var changedPrefix = vm.userConfig.cloudDrive
    changedPrefix.s3Prefix = "other-prefix"
    assertTrue(vm.requiresUnmountBeforeCloudChange(newConfig: changedPrefix), "changing s3Prefix while mounted must trigger unmount-all gate")
    vm.views = []
    print("  ✓ S4-UI-10: S3 s3Prefix reaches daemon config, vault discovery, and reconfiguration gate")

    // 3. OAuth loopback listener URL params & state mismatch rejection
    var oauthCont: CheckedContinuation<Result<OAuthSignInResult, Error>, Never>?
    let authURL = try await TarFSOAuthClient.prepareLoopbackSignIn(
        provider: "gdrive",
        clientIdOverride: "cid-123",
        clientSecretOverride: "csec-456"
    ) { outcome in
        oauthCont?.resume(returning: outcome)
        oauthCont = nil
    }
    let comps = URLComponents(url: authURL, resolvingAgainstBaseURL: false)
    let redirect = comps?.queryItems?.first(where: { $0.name == "redirect_uri" })?.value ?? ""
    assertTrue(redirect.hasPrefix("http://127.0.0.1:"), "loopback redirect_uri expected, got \(redirect)")
    assertEqual(comps?.queryItems?.first(where: { $0.name == "access_type" })?.value, "offline", "gdrive access_type=offline required")
    assertEqual(comps?.queryItems?.first(where: { $0.name == "prompt" })?.value, "consent", "gdrive prompt=consent required")

    // Send mismatched state to loopback callback and confirm rejection
    let oauthOutcome: Result<OAuthSignInResult, Error> = await withCheckedContinuation { cont in
        oauthCont = cont
        let cbURL = URL(string: "\(redirect)?code=abc&state=wrong-state")!
        Task {
            let (_, cbResp) = try await URLSession.shared.data(from: cbURL)
            assertEqual((cbResp as? HTTPURLResponse)?.statusCode, 200, "loopback listener should respond 200 HTML")
        }
    }
    if case .failure(let err) = oauthOutcome {
        assertTrue(err.localizedDescription.contains("state mismatch"), "expected state mismatch error, got \(err.localizedDescription)")
    } else {
        assertTrue(false, "expected state mismatch failure from loopback OAuth")
    }
    print("  ✓ OAuth loopback listener params & state-mismatch rejection")

    // 18. Symlink deduplication & symlink path preference in scanSyncFolders
    do {
        let fakeHome = tmpDir.appendingPathComponent("fake-home-symlinks")
        let cloudStorageGD = fakeHome.appendingPathComponent("Library/CloudStorage/GoogleDrive-user@example.com")
        let physicalMyDrive = cloudStorageGD.appendingPathComponent("My Drive")
        let physicalOneDrive = fakeHome.appendingPathComponent("Library/CloudStorage/OneDrive-Personal")
        try FileManager.default.createDirectory(at: physicalMyDrive, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: physicalOneDrive, withIntermediateDirectories: true)

        let symlinkGoogleDrive = fakeHome.appendingPathComponent("Google Drive")
        let symlinkOneDrive = fakeHome.appendingPathComponent("OneDrive")
        try FileManager.default.createSymbolicLink(at: symlinkGoogleDrive, withDestinationURL: cloudStorageGD)
        try FileManager.default.createSymbolicLink(at: symlinkOneDrive, withDestinationURL: physicalOneDrive)

        let suite18 = "com.tarfs.app.tests.18.\(UUID().uuidString)"
        let defaults18 = UserDefaults(suiteName: suite18)!
        defer { cleanupDefaultsSuite(suite18, defaults: defaults18) }
        defaults18.set(tmpDir.appendingPathComponent("cfg18.json").path, forKey: "com.tarfs.desktop.configFilePath")
        let store18 = TarFSConfigStore(defaults: defaults18)
        let vm18 = TarFSAppViewModel(configStore: store18)
        let detected = vm18.scanSyncFolders(homeDirectory: fakeHome.path)

        let expectedGDrive = symlinkGoogleDrive.appendingPathComponent("My Drive").path
        let expectedOneDrive = symlinkOneDrive.path
        assertEqual(detected.count, 2, "expected symlink deduplication to yield 2 unique sync folders, got \(detected)")
        assertTrue(detected.contains(where: { $0.path == expectedGDrive && $0.clientName == "Google Drive" }), "expected symlink-preferred Google Drive path \(expectedGDrive), got \(detected)")
        assertTrue(detected.contains(where: { $0.path == expectedOneDrive && $0.clientName == "OneDrive" }), "expected symlink-preferred OneDrive path \(expectedOneDrive), got \(detected)")
        assertTrue(!detected.contains(where: { $0.path == physicalMyDrive.path }), "canonical CloudStorage Google Drive path must be replaced by symlink")
        assertTrue(!detected.contains(where: { $0.path == physicalOneDrive.path }), "canonical CloudStorage OneDrive path must be replaced by symlink")
        print("  ✓ Symlink deduplication & symlink path preference in scanSyncFolders")
    }

    // 19. Vault Backup panel section, inspect-backup, mount-directly, and restore-to-cloud flows
    do {
        assertEqual(TarFSOperationSection.allCases.map(\.title), [
            "Cloud Drive",
            "Vaults & Mounts",
            "Staging & Upload",
            "Snapshots & Views",
            "Merge & Conflicts",
            "Vault Backup",
            "Logs & Diagnostics",
            "About",
        ], "TarFSOperationSection order must match current sidebar specification")

        let mock19 = try MockDaemonServer()
        defer { mock19.stop() }
        var recordedBackupCalls: [String] = []
        var navigatedSections: [TarFSOperationSection] = []
        var recordedRestoreRemoteDir: String?
        mock19.handler = { method, rawPath, body in
            let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
            recordedBackupCalls.append("\(method) \(path)")

            if path == "/api/v1/views/main/backup" && method == "POST" {
                return (200, [
                    "ok": true,
                    "data": ["task_id": "task-backup-19", "status": "queued"],
                ])
            }
            if path == "/api/v1/tasks/task-backup-19" && method == "GET" {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-backup-19",
                        "status": "succeeded",
                        "progress_pct": 100.0,
                        "stage": "Completed",
                        "result": [
                            "view_name": "main",
                            "verified_layers": 11,
                            "backup_manifest_path": "/Volumes/ExtBackup/VaultA-Backup-2026-11-21/backups/backup_1.json",
                            "synced_destination": "/Volumes/ExtBackup/VaultA-Backup-2026-11-21",
                        ],
                    ],
                ])
            }
            if path == "/api/v1/vaults/inspect-backup" && method == "POST" {
                return (200, [
                    "ok": true,
                    "data": [
                        "backup_dir": "/Volumes/ExtBackup/VaultA-Backup-2026-11-21",
                        "vault_id": "vault-a",
                        "views": ["main", "work"],
                        "layer_count": 7,
                        "has_complete_layer_pairs": true,
                        "manifest_authenticated": false,
                        "untrusted_manifest_layer_count": 7,
                        "untrusted_manifest_timestamp": "2026-11-21T10:00:00Z",
                    ],
                ])
            }
            if path == "/api/v1/vaults/restore" && method == "POST" {
                recordedRestoreRemoteDir = body["remote_dir"] as? String
                return (200, [
                    "ok": true,
                    "data": ["task_id": "task-restore-1", "status": "queued"],
                ])
            }
            if path == "/api/v1/tasks/task-restore-1" && method == "GET" {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-restore-1",
                        "status": "succeeded",
                        "progress": 100.0,
                        "stage": "Completed",
                        "result": [
                            "ok": true,
                            "data": [
                                "vault_id": "vault-a",
                                "target_vault_dir": "/tmp/Sync/TarFS/VaultA-Restored",
                                "restored_views": ["main", "work"],
                                "restored_layers": 7,
                                "published_to_remote": true,
                            ],
                        ],
                    ],
                ])
            }
            if path == "/api/v1/status" {
                return (200, [
                    "ok": true,
                    "data": ["version": "0.1.0", "vaults": [], "views": []],
                ])
            }
            return (200, ["ok": true, "data": [:]])
        }

        let suite19 = "com.tarfs.app.tests.19.\(UUID().uuidString)"
        let defaults19 = UserDefaults(suiteName: suite19)!
        defer { cleanupDefaultsSuite(suite19, defaults: defaults19) }
        defaults19.set(tmpDir.appendingPathComponent("cfg19.json").path, forKey: "com.tarfs.desktop.configFilePath")
        let store19 = TarFSConfigStore(defaults: defaults19)
        let vm19 = TarFSAppViewModel(configStore: store19)
        vm19.daemonAddress = "http://127.0.0.1:\(mock19.port)"
        vm19.userConfig.cloudDrive.mode = .syncFolder
        vm19.userConfig.cloudDrive.syncFolderPath = tmpDir.appendingPathComponent("CloudSync19").path
        vm19.onNavigateToSection = { sec in navigatedSections.append(sec) }

        let createdBackup = await vm19.createBackup(viewName: "main", destination: "/tmp/fallback-dest")
        assertEqual(createdBackup?.backupDir, "/Volumes/ExtBackup/VaultA-Backup-2026-11-21", "createBackup must prefer BackupReport.synced_destination")
        assertEqual(createdBackup?.verifiedLayers, 11, "createBackup must decode BackupReport.verified_layers")
        assertEqual(createdBackup?.manifestPath, "/Volumes/ExtBackup/VaultA-Backup-2026-11-21/backups/backup_1.json", "createBackup must decode BackupReport.backup_manifest_path")

        let inspected = await vm19.inspectBackup(backupDir: "/Volumes/ExtBackup/VaultA-Backup-2026-11-21")
        assertEqual(inspected?.vaultId, "vault-a", "inspectBackup should decode vault_id")
        assertEqual(inspected?.layerCount, 7, "inspectBackup should decode layer_count")
        assertEqual(inspected?.views ?? [], ["main", "work"], "inspectBackup should decode views")

        vm19.mountBackupDirectly(backupDir: "/Volumes/ExtBackup/VaultA-Backup-2026-11-21")
        assertEqual(vm19.pendingUnlockVaultDir, "/Volumes/ExtBackup/VaultA-Backup-2026-11-21", "mountBackupDirectly must set pendingUnlockVaultDir")
        assertEqual(navigatedSections.last, .mountVaults, "mountBackupDirectly must navigate to .mountVaults")
        let savedDirect = vm19.userConfig.vaults.first(where: { $0.vaultDir == "/Volumes/ExtBackup/VaultA-Backup-2026-11-21" })
        assertEqual(savedDirect?.readOnly, true, "mountBackupDirectly must default vault config to read-only")

        // saveUserConfig() inside mountBackupDirectly resets daemonAddress from userConfig.daemon; restore test mock URL.
        vm19.daemonAddress = "http://127.0.0.1:\(mock19.port)"

        let restoredDir = await vm19.restoreBackupToCloud(
            backupDir: "/Volumes/ExtBackup/VaultA-Backup-2026-11-21",
            targetVaultName: "VaultA-Restored",
            passphrase: "secret",
            useKeychain: false
        )
        let expectedRestoredDir = vm19.defaultVaultDir(vaultName: "VaultA-Restored")
        let expectedRemoteDir = "\(vm19.userConfig.cloudDrive.syncFolderPath)/TarFS/VaultA-Restored"
        assertEqual(restoredDir, expectedRestoredDir, "restoreBackupToCloud should return local vault dir under Application Support (lastMessage=\(vm19.lastMessage), calls=\(recordedBackupCalls))")
        assertEqual(recordedRestoreRemoteDir, expectedRemoteDir, "restoreBackupToCloud must scope Mode A remote_dir to <syncFolderPath>/TarFS/<vault_name>")
        assertTrue(expectedRestoredDir != expectedRemoteDir, "vault_dir and remote_dir must remain distinct directories")
        assertEqual(vm19.pendingUnlockVaultDir, expectedRestoredDir, "restoreBackupToCloud must set pendingUnlockVaultDir")
        assertTrue(recordedBackupCalls.contains("POST /api/v1/vaults/restore"), "expected POST /api/v1/vaults/restore call")
        print("  ✓ Vault Backup section, inspect-backup, mount-directly, and restore-to-cloud flows")
    }

    // 20. MACOS-BUG-22: Mode A remote_dir scoped to <syncFolderPath>/TarFS/<vault_name>, distinct from local vault_dir
    do {
        let syncRoot20 = tmpDir.appendingPathComponent("ModeASyncRoot20")
        let remoteVault20 = syncRoot20.appendingPathComponent("TarFS/CloudTest20")
        try FileManager.default.createDirectory(at: remoteVault20, withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: remoteVault20.appendingPathComponent("tarfs.vault").path, contents: Data())

        let mock20 = try MockDaemonServer()
        defer { mock20.stop() }
        var capturedInitVaultDir: String?
        var capturedInitRemoteDir: String?
        var capturedUnlockVaultDir: String?
        var capturedUnlockRemoteDir: String?

        mock20.handler = { method, rawPath, body in
            let path = rawPath.split(separator: "?").first.map(String.init) ?? rawPath
            if path == "/api/v1/vaults/init" && method == "POST" {
                capturedInitVaultDir = body["vault_dir"] as? String
                capturedInitRemoteDir = body["remote_dir"] as? String
                return (200, ["ok": true, "data": ["vault_id": "vid-20"]])
            }
            if path == "/api/v1/vaults/unlock" && method == "POST" {
                capturedUnlockVaultDir = body["vault_dir"] as? String
                capturedUnlockRemoteDir = body["remote_dir"] as? String
                return (200, ["ok": true, "data": ["task_id": "task-unlock-20", "status": "queued"]])
            }
            if path == "/api/v1/tasks/task-unlock-20" && method == "GET" {
                return (200, [
                    "ok": true,
                    "data": [
                        "task_id": "task-unlock-20",
                        "status": "succeeded",
                        "progress_pct": 100.0,
                        "stage": "Unlocked",
                        "result": ["ok": true, "data": ["vault_id": "vid-20"]],
                    ],
                ])
            }
            if path == "/api/v1/status" {
                return (200, ["ok": true, "data": ["version": "0.1.0", "vaults": [], "views": []]])
            }
            return (200, ["ok": true, "data": [:]])
        }

        let suite20 = "com.tarfs.app.tests.20.\(UUID().uuidString)"
        let defaults20 = UserDefaults(suiteName: suite20)!
        defer { cleanupDefaultsSuite(suite20, defaults: defaults20) }
        defaults20.set(tmpDir.appendingPathComponent("cfg20.json").path, forKey: "com.tarfs.desktop.configFilePath")
        let store20 = TarFSConfigStore(defaults: defaults20)
        let vm20 = TarFSAppViewModel(configStore: store20)
        vm20.daemonAddress = "http://127.0.0.1:\(mock20.port)"
        vm20.userConfig.cloudDrive.mode = .syncFolder
        vm20.userConfig.cloudDrive.syncFolderPath = syncRoot20.path
        vm20.clearSessionVaultDiscovery()

        let expectedLocalVaultDir = vm20.defaultVaultDir(vaultName: "CloudTest20")
        let expectedScopedRemoteDir = remoteVault20.path
        assertTrue(expectedLocalVaultDir != expectedScopedRemoteDir, "Mode A defaultVaultDir must be distinct from remote_dir")
        assertTrue(vm20.discoveredVaults.contains(where: { $0.name == "CloudTest20" && $0.vaultDir == expectedLocalVaultDir }), "Mode A discovery must map <syncFolderPath>/TarFS/<vault>/tarfs.vault to local defaultVaultDir")

        let initOk20 = await vm20.initVault(vaultDir: expectedLocalVaultDir, cacheDir: cacheDir, passphrase: "secret")
        assertTrue(initOk20, "initVault should succeed")
        assertEqual(capturedInitVaultDir, expectedLocalVaultDir, "initVault must send local vault_dir")
        assertEqual(capturedInitRemoteDir, expectedScopedRemoteDir, "initVault must send scoped Mode A remote_dir (<syncFolderPath>/TarFS/<vault_name>), never sync root")

        let unlockOk20 = await vm20.unlockVault(vaultDir: expectedLocalVaultDir, cacheDir: cacheDir, passphrase: "secret")
        assertTrue(unlockOk20, "unlockVault should succeed")
        assertEqual(capturedUnlockVaultDir, expectedLocalVaultDir, "unlockVault must send local vault_dir")
        assertEqual(capturedUnlockRemoteDir, expectedScopedRemoteDir, "unlockVault must send scoped Mode A remote_dir (<syncFolderPath>/TarFS/<vault_name>), never sync root")
        print("  ✓ MACOS-BUG-22: Mode A remote_dir scoped to <syncFolderPath>/TarFS/<vault_name> and distinct from local vault_dir")
    }

    // 21. Activity log persistence (0o600), size-based rotation, bounded reload, and Logs & Diagnostics / About sidebar sections
    do {
        assertEqual(TarFSOperationSection.logsDiagnostics.title, "Logs & Diagnostics", "logsDiagnostics section title")
        assertEqual(TarFSOperationSection.about.title, "About", "about section title")

        let suite21 = "com.tarfs.app.tests.21.\(UUID().uuidString)"
        let defaults21 = UserDefaults(suiteName: suite21)!
        defer { cleanupDefaultsSuite(suite21, defaults: defaults21) }
        defaults21.set(tmpDir.appendingPathComponent("cfg21.json").path, forKey: "com.tarfs.desktop.configFilePath")
        let store21 = TarFSConfigStore(defaults: defaults21)
        let vm21 = TarFSAppViewModel(configStore: store21)
        let runDir21 = tmpDir.appendingPathComponent("runtime21", isDirectory: true)
        vm21.userConfig.daemon.runtimeDir = runDir21.path
        vm21.activityLogMaxBytes = 120

        vm21.setFeedback("Mounted vault alpha", error: false)
        vm21.setFeedback("Sync failed: network timeout\nretrying", error: true)

        let logPath = vm21.activityLogURL.path
        assertTrue(FileManager.default.fileExists(atPath: logPath), "tarfs-app.log must be created")
        let attrs = try FileManager.default.attributesOfItem(atPath: logPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        assertEqual(perms & 0o777, 0o600, "tarfs-app.log must enforce 0o600 permissions")

        // Trigger first rotation by writing an entry past 120 bytes
        vm21.setFeedback("Snapshot uploaded layer_001 successfully", error: false)

        assertTrue(FileManager.default.fileExists(atPath: vm21.rotatedActivityLogURL.path), "tarfs-app.log.1 must exist after exceeding activityLogMaxBytes")
        let activeAfterFirstRotate = vm21.loadActivityLog()
        let rotatedAfterFirstRotate = try String(contentsOf: vm21.rotatedActivityLogURL, encoding: .utf8)
        assertTrue(activeAfterFirstRotate.contains("[INFO] Snapshot uploaded layer_001 successfully"), "active log must contain post-rotation entry: \(activeAfterFirstRotate)")
        assertTrue(rotatedAfterFirstRotate.contains("[ERROR] Sync failed: network timeout retrying"), "rotated log must preserve single-lined error entry: \(rotatedAfterFirstRotate)")

        // Trigger second rotation and verify active log stays bounded and preserves 0o600
        vm21.setFeedback("Pruned 2 stale mount leases", error: false)
        let activeContent = vm21.loadActivityLog()
        let rotatedContent = try String(contentsOf: vm21.rotatedActivityLogURL, encoding: .utf8)
        assertTrue(activeContent.contains("[INFO] Pruned 2 stale mount leases"), "active log must contain latest entry: \(activeContent)")
        assertTrue(rotatedContent.contains("[INFO] Snapshot uploaded layer_001 successfully"), "second rotation must replace .1 with previous active log: \(rotatedContent)")

        let activeAttrs = try FileManager.default.attributesOfItem(atPath: logPath)
        let activePerms = (activeAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        assertEqual(activePerms & 0o777, 0o600, "rotated new tarfs-app.log must preserve 0o600 permissions")

        // Verify bounded tail load drops partial leading line cleanly
        vm21.activityLogMaxBytes = 1_048_576
        for i in 1...10 {
            vm21.setFeedback("Batch event number \(i) completed", error: false)
        }
        let tail = vm21.loadActivityLog(maxBytes: 140)
        assertTrue(tail.contains("Batch event number 10 completed"), "bounded tail load must include newest entries")
        assertTrue(tail.hasPrefix("["), "bounded tail load must align to a full log line: \(tail)")
        print("  ✓ Activity log persistence (0o600), rotation (tarfs-app.log -> .1), and bounded reload")
    }

    // 22. DaemonSupervisor: SIGTERM->SIGKILL escalation, watchdog pipe EOF, and port-conflict diagnostics
    try await withTempDefaultsSuite("com.tarfs.app.tests.22") { defaults22, _ in
        try await withTempDir("tarfs_supervisor_test") { runDir22 in
            // 22a. Stubborn process trapping SIGTERM must be terminated via SIGKILL after graceSeconds
            let supStubborn = DaemonSupervisor()
            _ = try supStubborn.launch(
                executableURL: URL(fileURLWithPath: "/bin/sh"),
                arguments: ["-c", "trap '' TERM; while true; do sleep 1; done"],
                runtimeDir: runDir22,
                useWatchdogPipe: true
            )
            assertTrue(supStubborn.isRunning, "stubborn helper must be running after launch")
            await supStubborn.stopDaemon(graceSeconds: 0.3)
            assertTrue(!supStubborn.isRunning, "stopDaemon must escalate to SIGKILL and terminate stubborn process")

            // 22b. Watchdog pipe closure terminates a stdin-EOF process (and real tarfsd when built)
            let supPipe = DaemonSupervisor()
            let pipeRes = try supPipe.launch(
                executableURL: URL(fileURLWithPath: "/bin/cat"),
                arguments: [],
                runtimeDir: runDir22,
                useWatchdogPipe: true
            )
            assertTrue(pipeRes.pid > 0 && supPipe.isRunning, "cat helper must be running with watchdog pipe")
            supPipe.closeWatchdogPipe()
            let pipeDeadline = Date().addingTimeInterval(2.0)
            while supPipe.isRunning && Date() < pipeDeadline {
                try? await Task.sleep(nanoseconds: 25_000_000)
            }
            assertTrue(!supPipe.isRunning, "closing watchdog pipe must terminate stdin-EOF child")

            let repoRoot = URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
            let tarfsdBin = repoRoot.appendingPathComponent("target/debug/tarfsd")
            if FileManager.default.isExecutableFile(atPath: tarfsdBin.path) {
                let probe = try MockDaemonServer()
                let occupiedPort = probe.port
                probe.stop()

                let tarfsdRunDir = runDir22.appendingPathComponent("tarfsd-e2e", isDirectory: true)
                let supTarfsd = DaemonSupervisor()
                _ = try supTarfsd.launchTarfsd(
                    executableURL: tarfsdBin,
                    bindAddress: "127.0.0.1:\(occupiedPort)",
                    runtimeDir: tarfsdRunDir,
                    extraArguments: ["--no-tls"]
                )
                let sockPath = tarfsdRunDir.appendingPathComponent("tarfsd.sock").path
                let readyDeadline = Date().addingTimeInterval(3.0)
                while !FileManager.default.fileExists(atPath: sockPath) && Date() < readyDeadline {
                    try? await Task.sleep(nanoseconds: 25_000_000)
                }
                if FileManager.default.fileExists(atPath: sockPath) {
                    supTarfsd.closeWatchdogPipe()
                    let exitDeadline = Date().addingTimeInterval(2.0)
                    while supTarfsd.isRunning && Date() < exitDeadline {
                        try? await Task.sleep(nanoseconds: 25_000_000)
                    }
                    assertTrue(!supTarfsd.isRunning, "tarfsd --exit-on-stdin-eof must exit when watchdog pipe closes")
                    assertTrue(!FileManager.default.fileExists(atPath: sockPath), "tarfsd.sock must be removed on watchdog EOF")
                } else {
                    await supTarfsd.stopDaemon(graceSeconds: 0.5)
                }
            }

            // 22c. Stale/port-conflict detection surfaces actionable error in ViewModel
            let occupier = try MockDaemonServer()
            defer { occupier.stop() }
            let occupiedBind = "127.0.0.1:\(occupier.port)"

            defaults22.set(runDir22.appendingPathComponent("cfg22.json").path, forKey: "com.tarfs.desktop.configFilePath")
            let store22 = TarFSConfigStore(defaults: defaults22)
            let vm22 = TarFSAppViewModel(configStore: store22)

            let supConflict = DaemonSupervisor()
            var capturedError: String?
            _ = try supConflict.launch(
                executableURL: URL(fileURLWithPath: "/bin/sh"),
                arguments: ["-c", "exit 1"],
                runtimeDir: runDir22,
                bindAddress: occupiedBind,
                useWatchdogPipe: false
            ) { _, msg in
                capturedError = msg
                vm22.setFeedback(msg, error: true)
            }
            let errDeadline = Date().addingTimeInterval(2.0)
            while capturedError == nil && Date() < errDeadline {
                try? await Task.sleep(nanoseconds: 25_000_000)
            }
            assertTrue(capturedError != nil, "onUnexpectedExit must fire on non-zero exit")
            assertTrue(vm22.lastError, "ViewModel lastError must be true on port conflict")
            assertTrue(vm22.lastMessage.contains("already in use"), "Error message must diagnose occupied bind address: \(vm22.lastMessage)")

            // 22d. Stale tarfsd.log port-conflict entry from an earlier run must not misdiagnose a subsequent non-port failure
            let staleLogDir = runDir22.appendingPathComponent("stale-log-run", isDirectory: true)
            try FileManager.default.createDirectory(at: staleLogDir, withIntermediateDirectories: true)
            let staleLogURL = staleLogDir.appendingPathComponent("tarfsd.log")
            try "2026-01-01 ERROR Address already in use\n".write(to: staleLogURL, atomically: true, encoding: .utf8)
            let freePortProbe = try MockDaemonServer()
            let freePort = freePortProbe.port
            freePortProbe.stop()
            let supStale = DaemonSupervisor()
            var nonPortErr: String?
            _ = try supStale.launch(
                executableURL: URL(fileURLWithPath: "/bin/sh"),
                arguments: ["-c", "echo 'other fatal error' >&2; exit 2"],
                runtimeDir: staleLogDir,
                bindAddress: "127.0.0.1:\(freePort)",
                useWatchdogPipe: false
            ) { _, msg in
                nonPortErr = msg
            }
            let staleDeadline = Date().addingTimeInterval(2.0)
            while nonPortErr == nil && Date() < staleDeadline {
                try? await Task.sleep(nanoseconds: 25_000_000)
            }
            assertTrue(nonPortErr != nil, "onUnexpectedExit must fire on non-port exit")
            assertTrue(!(nonPortErr ?? "").contains("already in use"), "Stale log must not misdiagnose non-port failure: \(nonPortErr ?? "")")

            // 22e. IPv6 bracketed bind address check returns false on free port without crashing
            assertTrue(!DaemonSupervisor.isPortOccupied(bindAddress: "[::1]:\(freePort)"), "Free IPv6 loopback port should not report occupied")
        }
    }
    print("  ✓ DaemonSupervisor SIGKILL escalation, watchdog pipe EOF, and port-conflict diagnostics")

    // 23. MACOS-BUG-23: supported_mount_backends, stale config normalization, and backend rejection
    try await withTempDefaultsSuite("com.tarfs.app.tests.23") { defaults23, _ in
        try await withTempDir("tarfs_bug23_test") { dir23 in
            let cfg23URL = dir23.appendingPathComponent("cfg23.json")
            defaults23.set(cfg23URL.path, forKey: "com.tarfs.desktop.configFilePath")
            let store23 = TarFSConfigStore(defaults: defaults23)
            var cfg23 = TarFSUserConfig()
            cfg23.vaults = [
                SavedVaultConfig(
                    vaultId: "v23",
                    vaultDir: dir23.appendingPathComponent("vault23").path,
                    cacheDir: dir23.appendingPathComponent("cache23").path,
                    mountPoint: dir23.appendingPathComponent("mnt23").path,
                    mountBackend: "fskit",
                    activeView: "main",
                    preferredAuthMethod: .passphrase,
                    opItemRef: "",
                    customCliCmd: "",
                    readOnly: false,
                    autoUnlock: false,
                    autoMount: false
                )
            ]
            try store23.save(cfg23)

            let mock23 = try MockDaemonServer()
            defer { mock23.stop() }
            mock23.handler = { method, path, _ in
                if method == "GET" && path == "/api/v1/status" {
                    return (200, [
                        "ok": true,
                        "data": [
                            "version": "0.1.0",
                            "unlocked": false,
                            "supported_mount_backends": ["projection"],
                            "views": [],
                        ],
                    ])
                }
                if method == "GET" && path == "/api/v1/mounts/detached" {
                    return (200, ["ok": true, "data": []])
                }
                if method == "POST" && path.hasPrefix("/api/v1/views/main/mount") {
                    return (200, [
                        "ok": true,
                        "data": [
                            "view_name": "main",
                            "mount_point": dir23.appendingPathComponent("mnt23").path,
                            "requested_backend": "projection",
                            "active_backend": "projection",
                        ],
                    ])
                }
                return (404, ["ok": false, "error": "not found"])
            }

            let vm23 = TarFSAppViewModel(configStore: store23)
            vm23.daemonAddress = "http://127.0.0.1:\(mock23.port)"
            await vm23.refreshStatus()

            assertEqual(vm23.supportedMountBackends, ["projection"], "supportedMountBackends must reflect daemon status")
            assertTrue(!vm23.isBackendSupported(.fskit), "fskit must report unsupported when daemon only supports projection")
            assertTrue(vm23.isBackendSupported(.projection), "projection must report supported")
            assertEqual(vm23.effectiveBackend(for: "fskit"), .projection, "effectiveBackend must fall back to projection")
            assertEqual(vm23.userConfig.vaults.first?.mountBackend, "projection", "stale fskit in config.json must normalize to projection")
            let persisted23 = store23.load()
            assertEqual(persisted23?.vaults.first?.mountBackend, "projection", "normalized config.json must be persisted")

            let rejectedOk = await vm23.mountView(
                viewName: "main",
                mountPoint: dir23.appendingPathComponent("mnt23").path,
                backend: .fskit,
                readOnly: false
            )
            assertTrue(!rejectedOk && vm23.lastError, "mountView must reject unsupported .fskit backend")

            let acceptedOk = await vm23.mountView(
                viewName: "main",
                mountPoint: dir23.appendingPathComponent("mnt23").path,
                backend: .projection,
                readOnly: false
            )
            assertTrue(acceptedOk && !vm23.lastError, "mountView must succeed with .projection backend")
            assertTrue(vm23.lastMessage.contains("(projection)"), "Mount feedback must log actual active_backend (projection)")
        }
    }
    print("  ✓ MACOS-BUG-23: supported_mount_backends, config normalization, and backend gating")

    assertEqual(
        TarFSAppViewModel.formatGitBuildDisplay(info: [
            "TarFSGitCommit": "7520267",
            "TarFSGitDate": "2026-12-14",
        ]),
        "7520267 (2026-12-14)",
        "formatGitBuildDisplay should include short hash and date"
    )
    assertEqual(
        TarFSAppViewModel.formatGitBuildDisplay(info: ["TarFSGitCommit": "abc1234"]),
        "abc1234",
        "formatGitBuildDisplay should handle missing date"
    )
    assertEqual(
        TarFSAppViewModel.formatGitBuildDisplay(info: nil),
        "dev (unbundled)",
        "formatGitBuildDisplay should fall back when unbundled"
    )
    print("  ✓ About panel Git Commit formatting and unbundled fallback")

    print("All TarFSApp automated tests passed successfully!")
}

Task { @MainActor in
    do {
        try await runAllTests()
        exit(0)
    } catch {
        fputs("FAIL: Unhandled error: \(error)\n", stderr)
        exit(1)
    }
}
RunLoop.main.run()
