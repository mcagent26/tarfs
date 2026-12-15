import AppKit
import Combine
import Foundation
import os

public enum TarFSOperationSection: Int, CaseIterable {
    case cloudDrive = 0
    case mountVaults = 1
    case viewsSnapshots = 2
    case historyCompaction = 3
    case mergeConflicts = 4
    case vaultBackup = 5
    case logsDiagnostics = 6
    case about = 7

    public var title: String {
        switch self {
        case .cloudDrive: return "Cloud Drive"
        case .mountVaults: return "Vaults & Mounts"
        case .viewsSnapshots: return "Staging & Upload"
        case .historyCompaction: return "Snapshots & Views"
        case .mergeConflicts: return "Merge & Conflicts"
        case .vaultBackup: return "Vault Backup"
        case .logsDiagnostics: return "Logs & Diagnostics"
        case .about: return "About"
        }
    }

    public var systemImageName: String {
        switch self {
        case .cloudDrive: return "icloud.fill"
        case .mountVaults: return "externaldrive.fill.badge.checkmark"
        case .viewsSnapshots: return "camera.viewfinder"
        case .historyCompaction: return "clock.arrow.circlepath"
        case .mergeConflicts: return "arrow.triangle.merge"
        case .vaultBackup: return "archivebox.fill"
        case .logsDiagnostics: return "doc.text.magnifyingglass"
        case .about: return "info.circle.fill"
        }
    }
}

public enum TarFSMountBackendOption: String, CaseIterable {
    case projection = "projection"
    case fskit = "fskit"
    case fileprovider = "fileprovider"

    public var label: String {
        switch self {
        case .projection: return "Local Projection"
        case .fskit: return "FSKit (macOS 15.4+)"
        case .fileprovider: return "File Provider (macOS)"
        }
    }
}

public struct DaemonViewSummary: Identifiable, Equatable {
    public let id: String
    public let viewName: String
    public let vaultId: String
    public let mountPoint: String?
    public let mountId: String?
    public let backend: String?
    public let dirtyCount: Int
    public let conflictCount: Int
    public let readOnly: Bool
}

public struct DaemonVaultSummary: Identifiable, Equatable {
    public let id: String
    public let vaultId: String
    let vaultDir: String
    let locked: Bool
    let activeView: String?
}

struct DirtyEntryItem: Identifiable, Equatable {
    var id: String { path }
    let path: String
    let status: String
}

struct LayerEntryItem: Identifiable, Equatable {
    var id: String { layerId }
    let layerId: String
    let parentId: String
    let headViews: [String]
    let label: String
    let createdAt: String
    let entryCount: Int
    let tarSize: UInt64?
}

struct ConflictEntryItem: Identifiable, Equatable {
    var id: String { path }
    let path: String
    let detail: String
    let localSummary: String
    let incomingSummary: String
}

public struct DetachedMountItem: Identifiable, Equatable {
    public var id: String { "\(vaultId)|\(viewName)" }
    public let vaultId: String
    public let vaultDir: String
    public let cacheDir: String
    public let viewName: String
    public let mountPoint: String?
    public let mountBackend: String
    public let readOnly: Bool
    public let locked: Bool
    public let hasLeftoverFiles: Bool
    public let dirtyCount: Int
    public let hasStash: Bool
    public let remoteHeadMissing: Bool
    public let reason: String

    public var vaultName: String {
        let name = URL(fileURLWithPath: vaultDir).lastPathComponent
        return name.isEmpty ? vaultId : name
    }
}

public struct DetectedSyncFolder: Identifiable, Hashable {
    public let id: String
    public let path: String
    public let clientName: String

    public init(path: String, clientName: String) {
        self.id = path
        self.path = path
        self.clientName = clientName
    }
}

public struct DiscoveredVaultItem: Identifiable, Equatable {
    public let id: String
    public let vaultDir: String
    public let name: String
    public let savedConfig: SavedVaultConfig?
    public let liveVault: DaemonVaultSummary?
    public let mountedViews: [DaemonViewSummary]

    var isUnlocked: Bool {
        if let live = liveVault {
            return !live.locked
        }
        return false
    }

    var isMounted: Bool {
        !mountedViews.isEmpty
    }

    var totalDirtyCount: Int {
        mountedViews.reduce(0) { $0 + $1.dirtyCount }
    }

    var totalConflictCount: Int {
        mountedViews.reduce(0) { $0 + $1.conflictCount }
    }
}

final class LoopbackTLSDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust,
           challenge.protectionSpace.host == "127.0.0.1" || challenge.protectionSpace.host == "localhost" {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

@MainActor
public final class TarFSAppViewModel: ObservableObject {
    @Published public var daemonConnected: Bool = false
    @Published public var daemonStatusText: String = "Connecting to tarfsd..."
    @Published var daemonVersion: String = "-"
    @Published var daemonAddress: String = "https://127.0.0.1:7860"
    @Published var vaults: [DaemonVaultSummary] = []
    @Published var views: [DaemonViewSummary] = []
    @Published public var detachedMounts: [DetachedMountItem] = []
    @Published var dirtyEntries: [DirtyEntryItem] = []
    @Published var layers: [LayerEntryItem] = []
    @Published var conflicts: [ConflictEntryItem] = []
    @Published var selectedViewName: String = "main"
    @Published public var selectedVaultId: String? = nil
    @Published var lastMessage: String = "Ready"
    @Published var lastError: Bool = false
    @Published public var isBusy: Bool = false
    @Published public var activeOperation: String? = nil
    @Published public var activeProgress: Double? = nil
    @Published public var activeTaskId: String? = nil
    @Published public var activeTaskStage: String? = nil
    @Published public var activeTaskCancellable: Bool = false
    @Published public var activeTaskPollPaused: Bool = false

    @Published var fskitRegistrationOutput: String = "Not checked"
    @Published var fileProviderRegistrationOutput: String = "Not checked"
    @Published var finderSyncRegistrationOutput: String = "Not checked"
    @Published var detectedSyncFolders: [DetectedSyncFolder] = []
    @Published public var discoveredVaults: [DiscoveredVaultItem] = []

    @Published public var userConfig: TarFSUserConfig
    @Published public var supportedMountBackends: [String] = ["projection"]
    @Published public var isFirstRun: Bool
    @Published public var pendingUnlockVaultDir: String? = nil

    let configStore: TarFSConfigStore
    var onNavigateToSection: ((TarFSOperationSection) -> Void)?

    private let session: URLSession
    private let longSession: URLSession
    private var pollTimer: Timer?
    private var reattachedTaskPoll: Task<Void, Never>? = nil
    private var daemonTaskReachedTerminal: Bool = false
    private var inFlightCancelTaskIds: Set<String> = []
    private var sessionRemoteVaults: [DiscoveredVaultItem] = []
    private var sessionExplicitVaultDirs: [String] = []
    var taskStatusRequestOverride: ((String) async throws -> [String: Any])? = nil
    private var isRefreshingStatus: Bool = false
    private var didAttemptCloudSyncOnConnect: Bool = false
    private var hasSyncedCloudConfigOnConnect: Bool = false
    private(set) var lastUnlockedVaultId: String?
    public let runtimeDir: URL

    public init(configStore: TarFSConfigStore = TarFSConfigStore()) {
        self.configStore = configStore
        let loaded = configStore.load()
        let initialConfig = loaded ?? TarFSUserConfig()
        self.isFirstRun = (loaded == nil)
        self.userConfig = initialConfig
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        if !initialConfig.daemon.runtimeDir.isEmpty {
            self.runtimeDir = URL(fileURLWithPath: (initialConfig.daemon.runtimeDir as NSString).expandingTildeInPath)
        } else {
            self.runtimeDir = appSupport.appendingPathComponent("tarfsd", isDirectory: true)
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        cfg.timeoutIntervalForResource = 60
        self.session = URLSession(configuration: cfg, delegate: LoopbackTLSDelegate(), delegateQueue: nil)
        let longCfg = URLSessionConfiguration.ephemeral
        longCfg.timeoutIntervalForRequest = 120
        longCfg.timeoutIntervalForResource = 1800
        self.longSession = URLSession(configuration: longCfg, delegate: LoopbackTLSDelegate(), delegateQueue: nil)
        self.daemonAddress = Self.buildDaemonURL(from: initialConfig.daemon)
        self.detectedSyncFolders = scanSyncFolders()
        rebuildDiscoveredVaults()
    }

    static func buildDaemonURL(from daemon: DaemonSettingsConfig) -> String {
        let addr = daemon.bindAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostPort = addr.isEmpty ? "127.0.0.1:7860" : addr
        return "https://\(hostPort)"
    }

    func expandPath(_ path: String) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        return (trimmed as NSString).expandingTildeInPath
    }

    func reloadConfigFromStore() {
        if let loaded = configStore.load() {
            userConfig = loaded
            isFirstRun = false
        } else {
            userConfig = TarFSUserConfig()
            isFirstRun = true
        }
        daemonAddress = Self.buildDaemonURL(from: userConfig.daemon)
        detectedSyncFolders = scanSyncFolders()
        rebuildDiscoveredVaults()
    }

    func saveUserConfig() {
        do {
            if !userConfig.cloudDrive.syncFolderPath.isEmpty {
                userConfig.cloudDrive.syncFolderPath = expandPath(userConfig.cloudDrive.syncFolderPath)
            }
            try configStore.save(userConfig)
            isFirstRun = false
            daemonAddress = Self.buildDaemonURL(from: userConfig.daemon)
            rebuildDiscoveredVaults()
        } catch {
            setFeedback("Failed to save config: \(error.localizedDescription)", error: true)
        }
    }

    public func startPolling() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.refreshStatus(force: false)
            }
        }
        Task { await refreshStatus(force: false) }
    }

    public func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    public var activityLogMaxBytes: UInt64 = 1_048_576

    public var activityLogURL: URL {
        runtimeDir.appendingPathComponent("tarfs-app.log")
    }

    public var rotatedActivityLogURL: URL {
        runtimeDir.appendingPathComponent("tarfs-app.log.1")
    }

    public var appVersionDisplay: String {
        let info = Bundle.main.infoDictionary
        let shortVersion = info?["CFBundleShortVersionString"] as? String
        let buildVersion = info?["CFBundleVersion"] as? String
        if let short = shortVersion, !short.isEmpty {
            if let build = buildVersion, !build.isEmpty, build != short {
                return "\(short) (\(build))"
            }
            return short
        }
        return daemonVersion != "-" ? daemonVersion : "0.1.0 (dev)"
    }

    public static func formatGitBuildDisplay(info: [String: Any]?) -> String {
        let commit = (info?["TarFSGitCommit"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let date = (info?["TarFSGitDate"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !commit.isEmpty && commit != "unknown" {
            if !date.isEmpty && date != "unknown" {
                return "\(commit) (\(date))"
            }
            return commit
        }
        return "dev (unbundled)"
    }

    public var gitBuildDisplay: String {
        Self.formatGitBuildDisplay(info: Bundle.main.infoDictionary)
    }

    private static let activityLogTimestampFormatter: DateFormatter = {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return fmt
    }()

    public func setFeedback(_ message: String, error: Bool = false) {
        lastMessage = message
        lastError = error
        appendActivityLog(message, isError: error)
    }

    private func debugLog(_ message: String) {
        #if DEBUG
        let logger = Logger(subsystem: "com.tarfs.macos", category: "app")
        logger.debug("\(message, privacy: .public)")
        #endif
    }

    private func appendActivityLog(_ message: String, isError: Bool) {
        #if DEBUG
        let logger = Logger(subsystem: "com.tarfs.macos", category: "app")
        logger.info("\(message, privacy: .public)")
        #endif
        let fm = FileManager.default
        try? fm.createDirectory(at: runtimeDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let logURL = activityLogURL
        let timestamp = Self.activityLogTimestampFormatter.string(from: Date())
        let level = isError ? "ERROR" : "INFO"
        let singleLine = message.replacingOccurrences(of: "\r\n", with: " ").replacingOccurrences(of: "\n", with: " ")
        let line = "[\(timestamp)] [\(level)] \(singleLine)\n"
        guard let data = line.data(using: .utf8) else { return }

        if fm.fileExists(atPath: logURL.path),
           activityLogMaxBytes > 0,
           let attrs = try? fm.attributesOfItem(atPath: logURL.path),
           let currentSize = (attrs[.size] as? NSNumber)?.uint64Value,
           currentSize > 0,
           currentSize + UInt64(data.count) > activityLogMaxBytes {
            let rotatedURL = rotatedActivityLogURL
            try? fm.removeItem(at: rotatedURL)
            try? fm.moveItem(at: logURL, to: rotatedURL)
        }

        if !fm.fileExists(atPath: logURL.path) {
            fm.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        if let fh = try? FileHandle(forWritingTo: logURL) {
            fh.seekToEndOfFile()
            fh.write(data)
            try? fh.close()
        }
    }

    public func loadActivityLog(maxBytes: Int = 256 * 1024) -> String {
        let logURL = activityLogURL
        guard FileManager.default.fileExists(atPath: logURL.path),
              let fh = try? FileHandle(forReadingFrom: logURL) else {
            return ""
        }
        defer { try? fh.close() }
        let fileSize = fh.seekToEndOfFile()
        if fileSize == 0 {
            return ""
        }
        let boundedMax = UInt64(max(1, maxBytes))
        let truncated = fileSize > boundedMax
        let startOffset: UInt64 = truncated ? (fileSize - boundedMax) : 0
        fh.seek(toFileOffset: startOffset)
        let data = fh.readDataToEndOfFile()
        var text = String(decoding: data, as: UTF8.self)
        if truncated, let firstNewline = text.firstIndex(of: "\n") {
            text = String(text[text.index(after: firstNewline)...])
        }
        return text
    }

    public var totalConflictCount: Int {
        views.reduce(0) { $0 + $1.conflictCount }
    }

    public var activeMountedViews: [DaemonViewSummary] {
        views.filter { $0.mountPoint != nil }
    }

    public func hasDirtyActiveMounts() -> Bool {
        activeMountedViews.contains { $0.dirtyCount > 0 }
    }

    func pickDirectory(title: String, initialPath: String? = nil) -> String? {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.title = title
        if let initialPath = initialPath, !initialPath.isEmpty {
            let expanded = (initialPath as NSString).expandingTildeInPath
            if FileManager.default.fileExists(atPath: expanded) {
                panel.directoryURL = URL(fileURLWithPath: expanded)
            }
        }
        return panel.runModal() == .OK ? panel.url?.path : nil
    }

    @discardableResult
    public func scanSyncFolders(homeDirectory: String? = nil) -> [DetectedSyncFolder] {
        let fm = FileManager.default
        let home = homeDirectory ?? fm.homeDirectoryForCurrentUser.path
        var results: [DetectedSyncFolder] = []
        var canonicalToIndex: [String: Int] = [:]
        var isSymlinkByIndex: [Bool] = []

        func pathUsesSymlink(_ path: String, home: String) -> Bool {
            let expanded = (path as NSString).standardizingPath
            let homeStd = (home as NSString).standardizingPath
            var cursor = expanded
            while cursor.count >= homeStd.count && cursor != "/" {
                if let attrs = try? fm.attributesOfItem(atPath: cursor),
                   let fileType = attrs[.type] as? FileAttributeType,
                   fileType == .typeSymbolicLink {
                    return true
                }
                if cursor == homeStd { break }
                let parent = (cursor as NSString).deletingLastPathComponent
                if parent == cursor { break }
                cursor = parent
            }
            return false
        }

        func addIfDir(_ path: String, client: String) {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue else { return }
            let canonical = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
            let isSym = pathUsesSymlink(path, home: home)
            if let existingIdx = canonicalToIndex[canonical] {
                if isSym && !isSymlinkByIndex[existingIdx] {
                    results[existingIdx] = DetectedSyncFolder(path: path, clientName: client)
                    isSymlinkByIndex[existingIdx] = true
                }
                return
            }
            canonicalToIndex[canonical] = results.count
            results.append(DetectedSyncFolder(path: path, clientName: client))
            isSymlinkByIndex.append(isSym)
        }

        let cloudStorage = (home as NSString).appendingPathComponent("Library/CloudStorage")
        if let entries = try? fm.contentsOfDirectory(atPath: cloudStorage) {
            for entry in entries.sorted() {
                var full = (cloudStorage as NSString).appendingPathComponent(entry)
                let lower = entry.lowercased()
                let client: String
                if lower.contains("google") {
                    client = "Google Drive"
                    let myDrive = (full as NSString).appendingPathComponent("My Drive")
                    var isMyDriveDir: ObjCBool = false
                    if fm.fileExists(atPath: myDrive, isDirectory: &isMyDriveDir), isMyDriveDir.boolValue {
                        full = myDrive
                    }
                } else if lower.contains("onedrive") {
                    client = "OneDrive"
                } else if lower.contains("dropbox") {
                    client = "Dropbox"
                } else if lower.contains("icloud") {
                    client = "iCloud Drive"
                } else {
                    client = "CloudStorage"
                }
                addIfDir(full, client: client)
            }
        }

        let homeGoogleDrive = (home as NSString).appendingPathComponent("Google Drive")
        let homeMyDrive = (homeGoogleDrive as NSString).appendingPathComponent("My Drive")
        var isHomeMyDriveDir: ObjCBool = false
        if fm.fileExists(atPath: homeMyDrive, isDirectory: &isHomeMyDriveDir), isHomeMyDriveDir.boolValue {
            addIfDir(homeMyDrive, client: "Google Drive")
        } else {
            addIfDir(homeGoogleDrive, client: "Google Drive")
        }
        addIfDir((home as NSString).appendingPathComponent("Dropbox"), client: "Dropbox")
        addIfDir((home as NSString).appendingPathComponent("OneDrive"), client: "OneDrive")

        detectedSyncFolders = results
        return results
    }

    func addSessionVaultDir(_ dir: String) {
        let norm = expandPath(dir)
        guard !norm.isEmpty else { return }
        if !sessionExplicitVaultDirs.contains(norm) {
            sessionExplicitVaultDirs.append(norm)
        }
        rebuildDiscoveredVaults()
    }

    public func clearSessionVaultDiscovery() {
        sessionRemoteVaults.removeAll()
        sessionExplicitVaultDirs.removeAll()
        rebuildDiscoveredVaults()
    }

    public static func effectiveNamespace(for cloud: CloudDriveConfig) -> String {
        if cloud.provider == "s3" {
            let trimmedPrefix = cloud.s3Prefix
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !trimmedPrefix.isEmpty {
                return trimmedPrefix
            }
        }
        let trimmedNs = cloud.namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmedNs.isEmpty ? "TarFS" : trimmedNs
    }

    public func requiresUnmountBeforeCloudChange(newConfig: CloudDriveConfig) -> Bool {
        guard !activeMountedViews.isEmpty else { return false }
        let cur = userConfig.cloudDrive
        if newConfig.mode != cur.mode {
            return true
        }
        if newConfig.mode == .syncFolder {
            return expandPath(newConfig.syncFolderPath) != expandPath(cur.syncFolderPath)
        }
        if newConfig.provider != cur.provider
            || Self.effectiveNamespace(for: newConfig) != Self.effectiveNamespace(for: cur) {
            return true
        }
        if newConfig.provider == "s3" {
            return newConfig.s3Endpoint != cur.s3Endpoint
                || newConfig.s3Bucket != cur.s3Bucket
        }
        return false
    }

    func rebuildDiscoveredVaults() {
        let fm = FileManager.default
        var vaultDirs: [String] = []
        var seen = Set<String>()

        func appendVaultDirIfNew(_ rawDir: String) {
            let norm = (rawDir as NSString).expandingTildeInPath
            guard !norm.isEmpty, !seen.contains(norm) else { return }
            seen.insert(norm)
            vaultDirs.append(norm)
        }

        // Mode A: strictly scan <syncFolderPath>/TarFS/<vault_name>/tarfs.vault
        if userConfig.cloudDrive.mode == .syncFolder {
            let syncRoot = (userConfig.cloudDrive.syncFolderPath as NSString).expandingTildeInPath
            if !syncRoot.isEmpty, fm.fileExists(atPath: syncRoot) {
                let tarfsRoot = (syncRoot as NSString).appendingPathComponent("TarFS")
                if fm.fileExists(atPath: tarfsRoot),
                   let children = try? fm.contentsOfDirectory(atPath: tarfsRoot) {
                    for child in children.sorted() {
                        let candidate = (tarfsRoot as NSString).appendingPathComponent(child)
                        let marker = (candidate as NSString).appendingPathComponent("tarfs.vault")
                        if fm.fileExists(atPath: marker) {
                            appendVaultDirIfNew(defaultVaultDir(vaultName: child))
                        }
                    }
                }
            }
        }

        // Session-explicit local vaults added via "Add Existing Vault…"
        for explicitDir in sessionExplicitVaultDirs {
            appendVaultDirIfNew(explicitDir)
        }

        // Live vaults currently unlocked in tarfsd
        for live in vaults where !live.vaultDir.isEmpty {
            appendVaultDirIfNew(live.vaultDir)
        }

        var items: [DiscoveredVaultItem] = vaultDirs.map { dir in
            let saved = userConfig.vaults.first {
                ($0.vaultDir as NSString).expandingTildeInPath == dir
            }
            let live = vaults.first {
                ($0.vaultDir as NSString).expandingTildeInPath == dir
            }
            let mounted = views.filter { view in
                guard view.mountPoint != nil else { return false }
                if let live = live {
                    return view.vaultId == live.vaultId
                }
                return false
            }
            return DiscoveredVaultItem(
                id: dir,
                vaultDir: dir,
                name: URL(fileURLWithPath: dir).lastPathComponent,
                savedConfig: saved,
                liveVault: live,
                mountedViews: mounted
            )
        }

        // Mode B: append live remote vaults from GET /api/v1/cloud/vaults not already in unlocked/explicit list
        if userConfig.cloudDrive.mode == .directApi {
            let existingNames = Set(items.map { $0.name })
            for remote in sessionRemoteVaults where !existingNames.contains(remote.name) {
                let saved = userConfig.vaults.first {
                    ($0.vaultDir as NSString).expandingTildeInPath == (remote.vaultDir as NSString).expandingTildeInPath
                }
                items.append(DiscoveredVaultItem(
                    id: remote.id,
                    vaultDir: remote.vaultDir,
                    name: remote.name,
                    savedConfig: saved,
                    liveVault: nil,
                    mountedViews: []
                ))
            }
        }

        setIfChanged(\.discoveredVaults, items)
    }

    func upsertSavedVault(_ saved: SavedVaultConfig) {
        var normalized = saved
        normalized.vaultDir = expandPath(saved.vaultDir)
        normalized.cacheDir = expandPath(saved.cacheDir)
        normalized.mountPoint = expandPath(saved.mountPoint)
        if let idx = userConfig.vaults.firstIndex(where: { expandPath($0.vaultDir) == normalized.vaultDir }) {
            userConfig.vaults[idx] = normalized
        } else {
            userConfig.vaults.append(normalized)
        }
        saveUserConfig()
    }

    public func defaultVaultDir(vaultName: String) -> String {
        let sanitized = vaultName.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "/", with: "_")
        let name = sanitized.isEmpty ? "TarFSVault" : sanitized
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("TarFS/vaults/\(name)", isDirectory: true).path
    }

    func defaultCacheDir(forVaultDir vaultDir: String) -> String {
        let name = URL(fileURLWithPath: vaultDir).lastPathComponent
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first!
        return caches.appendingPathComponent("TarFS/\(name)", isDirectory: true).path
    }

    public func defaultMountPoint(forVaultDir vaultDir: String, viewName: String = "main") -> String {
        let name = URL(fileURLWithPath: vaultDir).lastPathComponent
        let cleanView = viewName.trimmingCharacters(in: .whitespacesAndNewlines)
        let suffix = cleanView.isEmpty ? "main" : cleanView
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/TarFS/\(name)-\(suffix)"
    }

    public func preferredMountPoint(forVaultDir vaultDir: String, viewName: String) -> String {
        let expVault = expandPath(vaultDir)
        if let detached = detachedMounts.first(where: {
            expandPath($0.vaultDir) == expVault && $0.viewName == viewName
        }), let mp = detached.mountPoint, !mp.isEmpty {
            return mp
        }
        if let saved = userConfig.vaults.first(where: {
            expandPath($0.vaultDir) == expVault && $0.activeView == viewName && !$0.mountPoint.isEmpty
        }) {
            return saved.mountPoint
        }
        return defaultMountPoint(forVaultDir: vaultDir, viewName: viewName)
    }

    func testCloudDriveConnection(s3SecretKey: String? = nil, apiToken: String? = nil) async -> (Bool, String) {
        let cloud = userConfig.cloudDrive
        if cloud.mode == .syncFolder {
            let path = (cloud.syncFolderPath as NSString).expandingTildeInPath
            guard !path.isEmpty else {
                return (false, "Select a local cloud sync folder first.")
            }
            var isDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue {
                let count = ((try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [])
                    .filter {
                        let sub = (path as NSString).appendingPathComponent($0)
                        return FileManager.default.fileExists(atPath: (sub as NSString).appendingPathComponent("tarfs.vault"))
                    }.count
                return (true, "Sync folder reachable (\(count) vault(s) found).")
            }
            return (false, "Sync folder does not exist: \(path)")
        } else {
            var secretToUse = ""
            switch cloud.provider {
            case "s3":
                let key = (s3SecretKey ?? "").isEmpty
                    ? (TarFSKeychainHelper.readSecret(account: "cloud:s3:secret_key") ?? "")
                    : (s3SecretKey ?? "")
                if cloud.s3Bucket.isEmpty || cloud.s3Endpoint.isEmpty || cloud.s3AccessKeyId.isEmpty {
                    return (false, "Enter S3 endpoint, bucket, and access key ID.")
                }
                if key.isEmpty {
                    return (false, "Enter S3 secret access key (stored securely in Keychain).")
                }
                secretToUse = key
            default:
                let tok = (apiToken ?? "").isEmpty
                    ? (TarFSKeychainHelper.readSecret(account: "cloud:\(cloud.provider):token") ?? "")
                    : (apiToken ?? "")
                if cloud.namespace.isEmpty {
                    return (false, "Enter remote vault namespace/folder.")
                }
                if tok.isEmpty {
                    return (false, "Sign in or provide OAuth token for \(cloud.provider).")
                }
                secretToUse = tok
            }

            let oauthClientSec = (cloud.provider == "s3")
                ? nil
                : TarFSKeychainHelper.readSecret(account: "cloud:\(cloud.provider):client_secret")
            let body = cloudConfigPayload(secret: secretToUse, oauthClientSecret: oauthClientSec)
            do {
                let cfgResp = try await requestJSON(path: "/api/v1/cloud/config", method: "POST", body: body)
                if (cfgResp["ok"] as? Bool) != true {
                    let err = cfgResp["error"] as? String ?? "Failed to configure cloud provider"
                    return (false, err)
                }
                let testResp = try await requestJSON(path: "/api/v1/cloud/test", method: "POST", body: [:])
                if (testResp["ok"] as? Bool) == true, let data = testResp["data"] as? [String: Any] {
                    let acct = (data["account"] as? String).map { " (\($0))" } ?? ""
                    let latency = (data["latency_ms"] as? Int).map { " · \($0) ms" } ?? ""
                    return (true, "Connected to \(cloud.provider)\(acct)\(latency).")
                } else {
                    let err = testResp["error"] as? String ?? "Cloud connection test failed"
                    return (false, err)
                }
            } catch {
                let nsErr = error as NSError
                if nsErr.domain == "TarFS" {
                    return (false, nsErr.localizedDescription)
                }
                return (false, "Daemon unreachable: \(error.localizedDescription)")
            }
        }
    }

    private func cloudConfigPayload(secret: String?, oauthClientSecret: String? = nil) -> [String: Any] {
        let cloud = userConfig.cloudDrive
        let ns = Self.effectiveNamespace(for: cloud)
        var body: [String: Any] = [
            "provider": cloud.provider,
            "namespace": ns,
        ]
        if let cid = cloud.oauthClientId?.trimmingCharacters(in: .whitespacesAndNewlines), !cid.isEmpty {
            body["client_id"] = cid
        }
        if cloud.provider == "s3" {
            body["s3_bucket"] = cloud.s3Bucket
            body["s3_region"] = cloud.s3Region.isEmpty ? "us-east-1" : cloud.s3Region
            body["s3_endpoint"] = cloud.s3Endpoint
            body["s3_access_key"] = cloud.s3AccessKeyId
        } else if let csec = oauthClientSecret?.trimmingCharacters(in: .whitespacesAndNewlines), !csec.isEmpty {
            body["oauth_client_secret"] = csec
        }
        if let sec = secret, !sec.isEmpty {
            body["secret"] = sec
        }
        return body
    }

    @discardableResult
    func configureCloudDriveOnDaemon(s3SecretKey: String? = nil, apiToken: String? = nil) async -> (Bool, String) {
        let cloud = userConfig.cloudDrive
        guard cloud.mode == .directApi else {
            return (true, "Sync folder mode active.")
        }
        let secret: String
        let oauthClientSec: String?
        if cloud.provider == "s3" {
            let override = (s3SecretKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            secret = !override.isEmpty ? override : (TarFSKeychainHelper.readSecret(account: "cloud:s3:secret_key") ?? "")
            oauthClientSec = nil
        } else {
            let override = (apiToken ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            secret = !override.isEmpty ? override : (TarFSKeychainHelper.readSecret(account: "cloud:\(cloud.provider):token") ?? "")
            oauthClientSec = TarFSKeychainHelper.readSecret(account: "cloud:\(cloud.provider):client_secret")
        }
        let body = cloudConfigPayload(secret: secret, oauthClientSecret: oauthClientSec)
        do {
            let cfgResp = try await requestJSON(path: "/api/v1/cloud/config", method: "POST", body: body)
            if (cfgResp["ok"] as? Bool) == true {
                hasSyncedCloudConfigOnConnect = true
                return (true, "Cloud Drive configuration synced with tarfsd.")
            } else {
                return (false, cfgResp["error"] as? String ?? "Failed to configure cloud provider on daemon")
            }
        } catch {
            let nsErr = error as NSError
            if nsErr.domain == "TarFS" {
                return (false, nsErr.localizedDescription)
            }
            return (false, "Daemon unreachable: \(error.localizedDescription)")
        }
    }

    func scanForVaults() async {
        guard userConfig.cloudDrive.mode == .directApi else {
            sessionRemoteVaults.removeAll()
            rebuildDiscoveredVaults()
            return
        }
        do {
            let ns = Self.effectiveNamespace(for: userConfig.cloudDrive)
            let encodedNs = ns.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ns
            let resp = try await requestJSON(path: "/api/v1/cloud/vaults?namespace=\(encodedNs)")
            guard (resp["ok"] as? Bool) == true,
                  let data = resp["data"] as? [String: Any],
                  let remoteNames = data["vaults"] as? [String] else {
                rebuildDiscoveredVaults()
                return
            }
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            sessionRemoteVaults = remoteNames.map { name in
                let localMirror = appSupport.appendingPathComponent("TarFS/vaults/\(name)", isDirectory: true).path
                return DiscoveredVaultItem(
                    id: "cloud:\(ns)/\(name)",
                    vaultDir: localMirror,
                    name: name,
                    savedConfig: nil,
                    liveVault: nil,
                    mountedViews: []
                )
            }
            rebuildDiscoveredVaults()
        } catch {
            // Non-fatal if daemon isn't configured yet
            rebuildDiscoveredVaults()
        }
    }

    func resolveAuthPassphrase(
        vaultDir: String,
        method: VaultAuthMethod,
        manualPassphrase: String?,
        enrollTouchId: Bool,
        opItemRef: String?,
        customCliCmd: String?
    ) async -> Result<String, NSError> {
        let keychainAccount = "vault:\(vaultDir)"
        switch method {
        case .keychainTouchId:
            let ok = await TarFSKeychainHelper.authenticateOwner(reason: "Unlock TarFS vault '\(URL(fileURLWithPath: vaultDir).lastPathComponent)'")
            guard ok else {
                return .failure(NSError(domain: "TarFS", code: 1, userInfo: [NSLocalizedDescriptionKey: "Touch ID / owner authentication cancelled."]))
            }
            guard let stored = TarFSKeychainHelper.readSecret(account: keychainAccount), !stored.isEmpty else {
                return .failure(NSError(domain: "TarFS", code: 2, userInfo: [NSLocalizedDescriptionKey: "No passphrase saved in Keychain for this vault. Use Passphrase once and enroll in Keychain."]))
            }
            return .success(stored)

        case .passphrase:
            guard let pass = manualPassphrase, !pass.isEmpty else {
                return .failure(NSError(domain: "TarFS", code: 3, userInfo: [NSLocalizedDescriptionKey: "Passphrase is required."]))
            }
            if enrollTouchId {
                _ = TarFSKeychainHelper.storeSecret(pass, account: keychainAccount)
            }
            return .success(pass)

        case .onePassword:
            let ref = (opItemRef ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !ref.isEmpty else {
                return .failure(NSError(domain: "TarFS", code: 4, userInfo: [NSLocalizedDescriptionKey: "Enter a 1Password item reference (op://Vault/Item/field)."]))
            }
            return runSecretCLI(executable: "/opt/homebrew/bin/op", fallbackExecutable: "/usr/local/bin/op", arguments: ["read", ref])

        case .customCli:
            let cmd = (customCliCmd ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cmd.isEmpty else {
                return .failure(NSError(domain: "TarFS", code: 5, userInfo: [NSLocalizedDescriptionKey: "Enter a CLI command that prints the passphrase to stdout."]))
            }
            return runSecretCLI(executable: "/bin/zsh", fallbackExecutable: nil, arguments: ["-c", cmd])
        }
    }

    private func runSecretCLI(executable: String, fallbackExecutable: String?, arguments: [String]) -> Result<String, NSError> {
        let fm = FileManager.default
        let exe: String
        if fm.isExecutableFile(atPath: executable) {
            exe = executable
        } else if let fb = fallbackExecutable, fm.isExecutableFile(atPath: fb) {
            exe = fb
        } else {
            return .failure(NSError(domain: "TarFS", code: 6, userInfo: [NSLocalizedDescriptionKey: "Executable not found: \(executable)"]))
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: exe)
        proc.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if proc.terminationStatus != 0 || out.isEmpty {
                let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? "Command exited with status \(proc.terminationStatus)"
                return .failure(NSError(domain: "TarFS", code: Int(proc.terminationStatus), userInfo: [NSLocalizedDescriptionKey: err]))
            }
            return .success(out)
        } catch {
            return .failure(NSError(domain: "TarFS", code: 7, userInfo: [NSLocalizedDescriptionKey: error.localizedDescription]))
        }
    }

    private func loadDaemonToken() -> String? {
        let tokenURL = runtimeDir.appendingPathComponent("daemon.token")
        guard let raw = try? String(contentsOf: tokenURL, encoding: .utf8) else {
            return nil
        }
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func beginOperation(_ label: String) -> Bool {
        if isBusy {
            let current = activeOperation ?? "another operation"
            setFeedback("Operation already in progress: \(current)", error: true)
            return false
        }
        isBusy = true
        activeOperation = label
        setFeedback(label)
        return true
    }

    private func endOperation() {
        if let taskId = activeTaskId, !taskId.isEmpty, !daemonTaskReachedTerminal {
            if !activeTaskPollPaused && reattachedTaskPoll == nil {
                spawnHandoffTaskPoll(taskId: taskId)
            }
            return
        }
        isBusy = false
        activeOperation = nil
        activeProgress = nil
        activeTaskId = nil
        activeTaskStage = nil
        activeTaskCancellable = false
        activeTaskPollPaused = false
        daemonTaskReachedTerminal = false
    }

    private func spawnHandoffTaskPoll(taskId: String) {
        if !inFlightCancelTaskIds.contains(taskId) {
            activeTaskCancellable = true
        }
        reattachedTaskPoll = Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer {
                self.reattachedTaskPoll = nil
                if !self.activeTaskPollPaused {
                    self.daemonTaskReachedTerminal = true
                }
                self.endOperation()
            }
            do {
                let finalResp = try await self.pollTask(taskId: taskId, resetTerminalFlag: false)
                if (finalResp["ok"] as? Bool) == true {
                    self.setFeedback("Operation completed")
                } else if !self.lastError {
                    self.setFeedback((finalResp["error"] as? String) ?? "Task finished", error: true)
                }
                if !self.activeTaskPollPaused {
                    await self.refreshStatus(force: true)
                }
            } catch {
                if !self.lastError {
                    self.setFeedback(error.localizedDescription, error: true)
                }
            }
        }
    }

    /// Submit a long-running daemon request with `?async=true` and poll `GET /api/v1/tasks/:task_id`
    /// every 500 ms until terminal status, reporting progress via `activeProgress` and `onProgress`.
    public func runAsyncTask(
        path: String,
        method: String = "POST",
        body: [String: Any]? = nil,
        onProgress: ((Double, String) -> Void)? = nil
    ) async throws -> [String: Any] {
        let asyncPath = path.contains("?") ? "\(path)&async=true" : "\(path)?async=true"
        let submitResp = try await requestJSON(path: asyncPath, method: method, body: body, longRunning: false)
        guard (submitResp["ok"] as? Bool) == true else {
            return submitResp
        }
        guard let data = submitResp["data"] as? [String: Any],
              let taskId = data["task_id"] as? String,
              !taskId.isEmpty else {
            // Route responded synchronously without queuing a task.
            return submitResp
        }
        return try await pollTask(taskId: taskId, onProgress: onProgress)
    }

    static func isRetryableTaskPollError(_ nsErr: NSError) -> Bool {
        if nsErr.domain == NSURLErrorDomain {
            switch nsErr.code {
            case NSURLErrorTimedOut,
                 NSURLErrorCannotFindHost,
                 NSURLErrorCannotConnectToHost,
                 NSURLErrorNetworkConnectionLost,
                 NSURLErrorDNSLookupFailed,
                 NSURLErrorNotConnectedToInternet,
                 NSURLErrorInternationalRoamingOff,
                 NSURLErrorCallIsActive,
                 NSURLErrorDataNotAllowed,
                 NSURLErrorResourceUnavailable:
                return true
            default:
                // Permanent URL/config/TLS trust failures (e.g. NSURLErrorServerCertificateUntrusted,
                // NSURLErrorServerCertificateHasBadDate, NSURLErrorBadURL, NSURLErrorUnsupportedURL)
                // are not retryable without user intervention.
                return false
            }
        }
        if nsErr.domain == "TarFS" {
            let code = nsErr.code
            return code == 408 || code == 429 || (500...599).contains(code)
        }
        return false
    }

    public func pollTask(
        taskId: String,
        onProgress: ((Double, String) -> Void)? = nil,
        resetTerminalFlag: Bool = true
    ) async throws -> [String: Any] {
        activeTaskId = taskId
        activeTaskPollPaused = false
        if resetTerminalFlag {
            daemonTaskReachedTerminal = false
        }
        if !inFlightCancelTaskIds.contains(taskId) {
            activeTaskCancellable = true
        }

        var hadTransientPollError = false

        while !Task.isCancelled {
            let pollResp: [String: Any]
            do {
                if let override = taskStatusRequestOverride {
                    pollResp = try await override(taskId)
                } else {
                    pollResp = try await requestJSON(path: "/api/v1/tasks/\(taskId)", method: "GET", longRunning: false)
                }
            } catch {
                let nsErr = error as NSError
                if Task.isCancelled || error is CancellationError || (nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled) {
                    return ["ok": false, "error": "Operation cancelled", "cancelled": true, "detached_poll": true]
                }
                if nsErr.domain == "TarFS" && nsErr.code == 404 {
                    daemonTaskReachedTerminal = true
                    throw error
                }
                if Self.isRetryableTaskPollError(nsErr) {
                    hadTransientPollError = true
                    if !inFlightCancelTaskIds.contains(taskId) {
                        activeTaskCancellable = true
                        activeOperation = "Task status unavailable (retrying…)"
                        setFeedback("Task status unavailable (retrying…): \(error.localizedDescription)", error: true)
                    }
                    onProgress?(activeProgress ?? 0, "Task status unavailable (retrying…)")
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    continue
                }
                // Permanent client/URL/TLS error (e.g. HTTP 400/401/403, untrusted cert, malformed URL):
                // stop automatic rapid retries, retain task ID and retry/cancel path, and do not infer daemon task is terminal.
                activeTaskPollPaused = true
                activeTaskCancellable = true
                let codeTag = (nsErr.domain == "TarFS") ? "HTTP \(nsErr.code)" : "\(nsErr.domain) \(nsErr.code)"
                let statusMsg = "Task status unavailable (\(codeTag): \(error.localizedDescription)) — retry status check or cancel task"
                activeOperation = "Task status unavailable (\(codeTag)) — Retry or Cancel"
                setFeedback(statusMsg, error: true)
                onProgress?(activeProgress ?? 0, activeOperation ?? statusMsg)
                return ["ok": false, "error": statusMsg, "poll_paused": true]
            }
            guard (pollResp["ok"] as? Bool) == true,
                  let taskData = pollResp["data"] as? [String: Any] else {
                let errMsg = (pollResp["error"] as? String) ?? "Failed to query task '\(taskId)'"
                hadTransientPollError = true
                if !inFlightCancelTaskIds.contains(taskId) {
                    activeTaskCancellable = true
                    activeOperation = "Task status unavailable (retrying…)"
                    setFeedback("Task status unavailable (retrying…): \(errMsg)", error: true)
                }
                onProgress?(activeProgress ?? 0, "Task status unavailable (retrying…)")
                try? await Task.sleep(nanoseconds: 500_000_000)
                continue
            }

            if hadTransientPollError {
                hadTransientPollError = false
                if lastMessage.hasPrefix("Task status unavailable") {
                    lastError = false
                }
            }

            let statusStr = ((taskData["status"] as? String) ?? "running").lowercased()
            let pct = (taskData["progress_pct"] as? NSNumber)?.doubleValue ?? 0.0
            let stage = (taskData["stage"] as? String) ?? ""

            activeProgress = pct
            if !stage.isEmpty {
                activeTaskStage = stage
                if !inFlightCancelTaskIds.contains(taskId) {
                    activeOperation = stage
                }
                if !lastError && !inFlightCancelTaskIds.contains(taskId) {
                    setFeedback(stage)
                }
            }
            onProgress?(pct, stage)

            switch statusStr {
            case "succeeded":
                daemonTaskReachedTerminal = true
                activeProgress = 100.0
                return ["ok": true, "data": taskData["result"] ?? [:]]
            case "failed":
                daemonTaskReachedTerminal = true
                let errMsg = (taskData["error"] as? String) ?? "Task failed"
                return ["ok": false, "error": errMsg]
            case "cancelled":
                daemonTaskReachedTerminal = true
                let errMsg = (taskData["error"] as? String) ?? "Operation cancelled"
                return ["ok": false, "error": errMsg, "cancelled": true]
            default:
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
        return ["ok": false, "error": "Operation cancelled", "cancelled": true, "detached_poll": true]
    }

    @discardableResult
    public func cancelTask(id taskId: String) async -> Bool {
        guard !taskId.isEmpty else { return false }
        let previousOp = (activeOperation == "Cancelling…") ? activeTaskStage : activeOperation
        inFlightCancelTaskIds.insert(taskId)
        activeTaskCancellable = false
        activeOperation = "Cancelling…"
        setFeedback("Cancelling operation…")
        defer { inFlightCancelTaskIds.remove(taskId) }
        do {
            let resp = try await requestJSON(path: "/api/v1/tasks/\(taskId)/cancel", method: "POST", body: [:], longRunning: false)
            if (resp["ok"] as? Bool) == true {
                if activeTaskPollPaused && activeTaskId == taskId {
                    activeTaskPollPaused = false
                    daemonTaskReachedTerminal = true
                    setFeedback("Operation cancelled")
                    endOperation()
                }
                return true
            }
            let errMsg = (resp["error"] as? String) ?? "Cancel request rejected"
            handleCancelFailure(taskId: taskId, previousOp: previousOp, errorMessage: errMsg)
            return false
        } catch {
            handleCancelFailure(taskId: taskId, previousOp: previousOp, errorMessage: error.localizedDescription)
            return false
        }
    }

    private func handleCancelFailure(taskId: String, previousOp: String?, errorMessage: String) {
        if activeTaskId == taskId {
            activeOperation = previousOp ?? activeTaskStage ?? "Task still running"
            activeTaskCancellable = true
        } else if !isBusy && reattachedTaskPoll == nil {
            startBackgroundTaskPoll(
                taskId: taskId,
                kind: "task",
                initialProgress: activeProgress ?? 0,
                initialStage: previousOp ?? "Task still running",
                preserveErrorBanner: true
            )
        }
        setFeedback("Failed to cancel task: \(errorMessage)", error: true)
    }

    public func cancelActiveTask() async {
        guard let taskId = activeTaskId, !taskId.isEmpty else { return }
        _ = await cancelTask(id: taskId)
    }

    public func retryActiveTaskPoll() async {
        guard let taskId = activeTaskId, !taskId.isEmpty else { return }
        activeTaskPollPaused = false
        lastError = false
        let stage = activeTaskStage ?? "Retrying task status…"
        activeOperation = stage
        setFeedback(stage)
        if reattachedTaskPoll == nil {
            spawnHandoffTaskPoll(taskId: taskId)
        }
    }

    private func startBackgroundTaskPoll(
        taskId: String,
        kind: String,
        initialProgress: Double,
        initialStage: String,
        preserveErrorBanner: Bool
    ) {
        let label = initialStage.isEmpty ? "Resuming \(kind)…" : initialStage
        guard beginOperation(label) else { return }
        activeTaskId = taskId
        activeProgress = initialProgress
        activeTaskStage = initialStage
        activeTaskCancellable = true

        reattachedTaskPoll = Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer {
                self.reattachedTaskPoll = nil
                if !self.activeTaskPollPaused {
                    self.daemonTaskReachedTerminal = true
                }
                self.endOperation()
            }
            if preserveErrorBanner {
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            do {
                let finalResp = try await self.pollTask(taskId: taskId)
                if (finalResp["ok"] as? Bool) == true {
                    self.setFeedback("Completed \(kind)")
                } else {
                    self.setFeedback((finalResp["error"] as? String) ?? "Task failed", error: true)
                }
                await self.refreshStatus(force: true)
            } catch {
                self.setFeedback(error.localizedDescription, error: true)
            }
        }
    }

    public func reattachRunningTasks() async {
        guard !isBusy, reattachedTaskPoll == nil else { return }
        do {
            let resp = try await requestJSON(path: "/api/v1/tasks", method: "GET", longRunning: false)
            guard (resp["ok"] as? Bool) == true,
                  let list = resp["data"] as? [[String: Any]] else { return }
            guard let running = list.first(where: {
                let st = (($0["status"] as? String) ?? "").lowercased()
                return st == "running" || st == "queued"
            }),
            let taskId = running["task_id"] as? String, !taskId.isEmpty else {
                return
            }

            let pct = (running["progress_pct"] as? NSNumber)?.doubleValue ?? 0.0
            let stage = (running["stage"] as? String) ?? ""
            let kind = (running["kind"] as? String) ?? "task"
            startBackgroundTaskPoll(
                taskId: taskId,
                kind: kind,
                initialProgress: pct,
                initialStage: stage,
                preserveErrorBanner: false
            )
        } catch {
            // Daemon may not be ready or task listing unavailable; ignore silently.
        }
    }

    func requestJSON(path: String, method: String = "GET", body: [String: Any]? = nil, longRunning: Bool = true) async throws -> [String: Any] {
        guard let url = URL(string: "\(daemonAddress)\(path)") else {
            throw NSError(domain: "TarFS", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid daemon URL"])
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = longRunning ? 1800 : 30
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = loadDaemonToken(), !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let body = body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body, options: [])
        }
        let targetSession = longRunning ? longSession : session
        let maxAttempts = (method == "GET" && path != "/api/v1/status" && path != "/api/v1/vaults") ? 2 : 1
        var lastErr: Error?
        var data = Data()
        var resp: URLResponse = URLResponse()
        for attempt in 1...maxAttempts {
            do {
                (data, resp) = try await targetSession.data(for: req)
                lastErr = nil
                break
            } catch {
                lastErr = error
                let nsErr = error as NSError
                let isTransient = nsErr.domain == NSURLErrorDomain && (
                    nsErr.code == NSURLErrorTimedOut ||
                    nsErr.code == NSURLErrorNetworkConnectionLost ||
                    nsErr.code == NSURLErrorCannotConnectToHost
                )
                if attempt < maxAttempts && isTransient {
                    debugLog("HTTP \(method) \(path) transient error (\(nsErr.code)); retrying...")
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    continue
                }
                throw error
            }
        }
        if let err = lastErr {
            throw err
        }
        let http = resp as? HTTPURLResponse
        let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        if let code = http?.statusCode, code >= 400 {
            let errMsg = (parsed["error"] as? String) ?? "HTTP \(code)"
            debugLog("HTTP \(method) \(path) -> \(code) error=\(errMsg)")
            throw NSError(domain: "TarFS", code: code, userInfo: [NSLocalizedDescriptionKey: errMsg])
        }
        let okFlag = (parsed["ok"] as? Bool) ?? true
        if !okFlag, let errMsg = parsed["error"] as? String {
            debugLog("HTTP \(method) \(path) -> \(http?.statusCode ?? 200) ok=false error=\(errMsg)")
        } else if path != "/api/v1/status" {
            debugLog("HTTP \(method) \(path) -> \(http?.statusCode ?? 200) ok=\(okFlag)")
        }
        return parsed
    }

    /// Assigns only when the value differs so `@Published` subscribers (and the
    /// AppKit views they rebuild) are not woken by every 3s poll with identical data.
    /// Uses a key path (not `inout`): an `inout` write-back to a `@Published` property
    /// would publish even when the value is unchanged.
    private func setIfChanged<T: Equatable>(_ keyPath: ReferenceWritableKeyPath<TarFSAppViewModel, T>, _ newValue: T) {
        if self[keyPath: keyPath] != newValue { self[keyPath: keyPath] = newValue }
    }

    public func refreshStatus(force: Bool = true) async {
        if isRefreshingStatus {
            guard force else { return }
            for _ in 0..<40 where isRefreshingStatus {
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
            if isRefreshingStatus { return }
        }
        isRefreshingStatus = true
        defer { isRefreshingStatus = false }

        do {
            let resp = try await requestJSON(path: "/api/v1/status", longRunning: false)
            let ok = (resp["ok"] as? Bool) ?? false
            let wasConnected = daemonConnected
            setIfChanged(\.daemonConnected, ok)
            setIfChanged(\.daemonStatusText, ok ? "Connected (HTTPS)" : "Daemon error")
            if ok && (!wasConnected || !didAttemptCloudSyncOnConnect) && userConfig.cloudDrive.mode == .directApi {
                didAttemptCloudSyncOnConnect = true
                _ = await configureCloudDriveOnDaemon()
                await scanForVaults()
            } else if ok && !wasConnected {
                await scanForVaults()
            }
            if let data = resp["data"] as? [String: Any] {
                setIfChanged(\.daemonVersion, (data["version"] as? String) ?? "0.1.0")
                if let supported = data["supported_mount_backends"] as? [String], !supported.isEmpty {
                    setIfChanged(\.supportedMountBackends, supported)
                } else {
                    setIfChanged(\.supportedMountBackends, ["projection"])
                }
                normalizeUnsupportedSavedBackends()
                let unlocked = (data["unlocked"] as? Bool) ?? false
                let statusVaultId = (data["vault_id"] as? String) ?? ""
                let statusVaultDir = (data["vault_dir"] as? String) ?? ""

                if unlocked {
                    if let vaultsResp = try? await requestJSON(path: "/api/v1/vaults"),
                       let vaultList = vaultsResp["data"] as? [[String: Any]] {
                        let newVaults = vaultList.map { v in
                            DaemonVaultSummary(
                                id: (v["vault_id"] as? String) ?? UUID().uuidString,
                                vaultId: (v["vault_id"] as? String) ?? "",
                                vaultDir: (v["vault_dir"] as? String) ?? "",
                                locked: false,
                                activeView: nil
                            )
                        }
                        setIfChanged(\.vaults, newVaults)
                    } else if !statusVaultId.isEmpty {
                        setIfChanged(\.vaults, [
                            DaemonVaultSummary(
                                id: statusVaultId,
                                vaultId: statusVaultId,
                                vaultDir: statusVaultDir,
                                locked: false,
                                activeView: nil
                            )
                        ])
                    } else {
                        setIfChanged(\.vaults, [])
                    }
                } else {
                    setIfChanged(\.vaults, [])
                }

                if let viewList = data["views"] as? [[String: Any]] {
                    let newViews = viewList.map { vw in
                        let name = (vw["view_name"] as? String) ?? "main"
                        let vid = (vw["vault_id"] as? String) ?? statusVaultId
                        let savedBackend = userConfig.vaults.first(where: { expandPath($0.vaultDir) == expandPath(statusVaultDir) })?.mountBackend
                        return DaemonViewSummary(
                            id: name,
                            viewName: name,
                            vaultId: vid,
                            mountPoint: vw["mount_point"] as? String,
                            mountId: vw["mount_id"] as? String,
                            backend: (vw["mount_backend"] as? String) ?? (vw["backend"] as? String) ?? savedBackend,
                            dirtyCount: (vw["dirty_count"] as? Int) ?? 0,
                            conflictCount: (vw["conflict_count"] as? Int) ?? 0,
                            readOnly: (vw["read_only"] as? Bool) ?? false
                        )
                    }
                    setIfChanged(\.views, newViews)
                    if let first = views.first, !views.contains(where: { $0.viewName == selectedViewName }) {
                        selectedViewName = first.viewName
                    }
                } else {
                    setIfChanged(\.views, [])
                }
                await refreshDetachedMounts()
                rebuildDiscoveredVaults()
                if ok && !wasConnected {
                    await reattachRunningTasks()
                }
            }
        } catch {
            daemonConnected = false
            didAttemptCloudSyncOnConnect = false
            daemonStatusText = "Disconnected"
        }
    }

    private func refreshDetachedMounts() async {
        do {
            let resp = try await requestJSON(path: "/api/v1/mounts/detached", longRunning: false)
            if let list = resp["data"] as? [[String: Any]] {
                let newDetached = list.map { d in
                    DetachedMountItem(
                        vaultId: (d["vault_id"] as? String) ?? "",
                        vaultDir: (d["vault_dir"] as? String) ?? "",
                        cacheDir: (d["cache_dir"] as? String) ?? "",
                        viewName: (d["view_name"] as? String) ?? "",
                        mountPoint: d["mount_point"] as? String,
                        mountBackend: (d["mount_backend"] as? String) ?? "projection",
                        readOnly: (d["read_only"] as? Bool) ?? false,
                        locked: (d["locked"] as? Bool) ?? true,
                        hasLeftoverFiles: (d["has_leftover_files"] as? Bool) ?? false,
                        dirtyCount: (d["dirty_count"] as? Int) ?? 0,
                        hasStash: (d["has_stash"] as? Bool) ?? false,
                        remoteHeadMissing: (d["remote_head_missing"] as? Bool) ?? false,
                        reason: (d["reason"] as? String) ?? "detached"
                    )
                }
                setIfChanged(\.detachedMounts, newDetached)
            } else {
                setIfChanged(\.detachedMounts, [])
            }
        } catch {
            // Keep prior state on transient error
        }
    }

    @discardableResult
    func mergeRemoteForView(viewName: String, vaultId: String? = nil) async -> Bool {
        guard beginOperation("Merging remote changes into '\(viewName)'…") else { return false }
        defer { endOperation() }
        var body: [String: Any] = ["all_siblings": true]
        if let vid = vaultId, !vid.isEmpty {
            body["vault_id"] = vid
        }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)/merge",
                method: "POST",
                body: body
            )
            guard (resp["ok"] as? Bool) == true else {
                setFeedback((resp["error"] as? String) ?? "Merge remote failed", error: true)
                return false
            }
            let conflicts = ((resp["data"] as? [String: Any])?["conflicts"] as? Int)
                ?? (resp["conflicts"] as? Int)
                ?? 0
            if conflicts > 0 {
                setFeedback("Merged remote into '\(viewName)' with \(conflicts) conflict(s) — resolve in Conflicts tab, then snapshot", error: true)
                await refreshStatus()
                return false
            }
            var snapBody: [String: Any] = [
                "message": "Merge remote changes into \(viewName)",
                "force": true,
            ]
            if let vid = vaultId, !vid.isEmpty {
                snapBody["vault_id"] = vid
            }
            let snapResp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)/snapshot",
                method: "POST",
                body: snapBody
            )
            if (snapResp["ok"] as? Bool) == true {
                setFeedback("Merged remote changes into '\(viewName)' and synced to cloud")
                await refreshStatus()
                return true
            } else {
                setFeedback((snapResp["error"] as? String) ?? "Merge commit snapshot failed", error: true)
                await refreshStatus()
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    @discardableResult
    func recoverDetachedAsNewView(_ item: DetachedMountItem, newViewName: String) async -> Bool {
        guard beginOperation("Saving '\(item.vaultName)/\(item.viewName)' as '\(newViewName)'…") else { return false }
        defer { endOperation() }
        var body: [String: Any] = [
            "new_view": newViewName,
            "vault_id": item.vaultId,
        ]
        if let mp = item.mountPoint, !mp.isEmpty {
            body["mount_point"] = mp
        }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/views/\(item.viewName)/recover-as",
                method: "POST",
                body: body,
                longRunning: true
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Saved detached '\(item.vaultName)/\(item.viewName)' as new view '\(newViewName)'")
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Recovery failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    @discardableResult
    func discardDetachedMount(_ item: DetachedMountItem) async -> Bool {
        guard beginOperation("Discarding detached state for '\(item.vaultName)/\(item.viewName)'…") else { return false }
        defer { endOperation() }
        var body: [String: Any] = ["vault_id": item.vaultId]
        if let mp = item.mountPoint, !mp.isEmpty {
            body["mount_point"] = mp
        }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/views/\(item.viewName)/discard-detached",
                method: "POST",
                body: body,
                longRunning: true
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Discarded detached state for '\(item.vaultName)/\(item.viewName)'")
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Discard failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    public func configuredRemoteDir(forVaultDir vaultDir: String) -> String? {
        guard userConfig.cloudDrive.mode == .syncFolder else { return nil }
        let expanded = expandPath(userConfig.cloudDrive.syncFolderPath)
        guard !expanded.isEmpty else { return nil }
        let vaultName = URL(fileURLWithPath: expandPath(vaultDir)).lastPathComponent
        guard !vaultName.isEmpty, vaultName != "/", vaultName != "." else { return nil }
        return "\(expanded)/TarFS/\(vaultName)"
    }

    private func configuredCloudRequestParams(vaultDir: String) -> ([String: Any], String, String)? {
        guard userConfig.cloudDrive.mode == .directApi else { return nil }
        let cloud = userConfig.cloudDrive
        let vaultName = URL(fileURLWithPath: vaultDir).lastPathComponent
        var payload = cloudConfigPayload(secret: nil)
        if !vaultName.isEmpty {
            payload["vault_name"] = vaultName
        }
        let secretAccount = (cloud.provider == "s3")
            ? "cloud:s3:secret_key"
            : "cloud:\(cloud.provider):token"
        let secret = TarFSKeychainHelper.readSecret(account: secretAccount) ?? ""
        let oauthClientSecret = (cloud.provider == "s3")
            ? ""
            : (TarFSKeychainHelper.readSecret(account: "cloud:\(cloud.provider):client_secret") ?? "")
        return (payload, secret, oauthClientSecret)
    }

    func initVault(vaultDir: String, cacheDir: String, passphrase: String) async -> Bool {
        guard beginOperation("Initializing vault…") else { return false }
        defer { endOperation() }
        let expVault = expandPath(vaultDir)
        let expCache = expandPath(cacheDir)
        var body: [String: Any] = ["vault_dir": expVault, "cache_dir": expCache, "passphrase": passphrase]
        if let remoteDir = configuredRemoteDir(forVaultDir: expVault) {
            body["remote_dir"] = remoteDir
        } else if let (cloudPayload, secret, oauthClientSecret) = configuredCloudRequestParams(vaultDir: expVault) {
            body["cloud"] = cloudPayload
            if !secret.isEmpty {
                body["cloud_secret"] = secret
            }
            if !oauthClientSecret.isEmpty {
                body["oauth_client_secret"] = oauthClientSecret
            }
        }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/vaults/init",
                method: "POST",
                body: body,
                longRunning: true
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Initialized vault at \(expVault)")
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Init failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    public func unlockVault(
        vaultDir: String,
        cacheDir: String,
        passphrase: String,
        onProgress: ((Double, String) -> Void)? = nil
    ) async -> Bool {
        guard beginOperation("Unlocking vault…") else { return false }
        defer { endOperation() }
        let expVault = expandPath(vaultDir)
        let expCache = expandPath(cacheDir)
        var body: [String: Any] = ["vault_dir": expVault, "cache_dir": expCache, "passphrase": passphrase]
        if let remoteDir = configuredRemoteDir(forVaultDir: expVault) {
            body["remote_dir"] = remoteDir
        } else if let (cloudPayload, secret, oauthClientSecret) = configuredCloudRequestParams(vaultDir: expVault) {
            body["cloud"] = cloudPayload
            if !secret.isEmpty {
                body["cloud_secret"] = secret
            }
            if !oauthClientSecret.isEmpty {
                body["oauth_client_secret"] = oauthClientSecret
            }
        }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/vaults/unlock",
                method: "POST",
                body: body,
                onProgress: onProgress
            )
            if (resp["ok"] as? Bool) == true {
                if let data = resp["data"] as? [String: Any], let vid = data["vault_id"] as? String {
                    lastUnlockedVaultId = vid
                }
                setFeedback("Unlocked vault at \(expVault)")
                await refreshStatus()
                return true
            } else {
                if (resp["detached_poll"] as? Bool) != true {
                    setFeedback((resp["error"] as? String) ?? "Unlock failed", error: true)
                }
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    public func unlockAndMountVault(
        vaultDir: String,
        cacheDir: String,
        viewName: String,
        mountPoint: String,
        backend: TarFSMountBackendOption,
        readOnly: Bool,
        passphrase: String
    ) async -> Bool {
        let expVault = expandPath(vaultDir)
        let targetVaultId: String?
        if let alreadyUnlocked = vaults.first(where: { $0.vaultDir == expVault && !$0.locked }) {
            targetVaultId = alreadyUnlocked.vaultId
        } else {
            lastUnlockedVaultId = nil
            let unlocked = await unlockVault(vaultDir: vaultDir, cacheDir: cacheDir, passphrase: passphrase)
            guard unlocked else { return false }
            targetVaultId = lastUnlockedVaultId
        }
        let mp = (mountPoint as NSString).expandingTildeInPath
        try? FileManager.default.createDirectory(atPath: mp, withIntermediateDirectories: true)
        return await mountView(viewName: viewName, mountPoint: mp, backend: backend, readOnly: readOnly, vaultId: targetVaultId)
    }

    public var selectableMountedVaults: [DiscoveredVaultItem] {
        let mounted = discoveredVaults.filter { $0.isMounted && $0.liveVault != nil }
        if !mounted.isEmpty {
            return mounted
        }
        return discoveredVaults.filter { $0.isUnlocked && $0.liveVault != nil }
    }

    private func resolvedVaultId(_ vaultId: String?) -> String? {
        if let v = vaultId, !v.isEmpty { return v }
        if let s = selectedVaultId, !s.isEmpty { return s }
        return selectableMountedVaults.first?.liveVault?.vaultId
    }

    private func vaultQuery(_ vaultId: String?) -> String {
        guard let vid = resolvedVaultId(vaultId),
              let enc = vid.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) else {
            return ""
        }
        return "?vault_id=\(enc)"
    }

    private func vaultViewLabel(_ vaultId: String?, viewName: String) -> String {
        if let vid = resolvedVaultId(vaultId),
           let item = discoveredVaults.first(where: { $0.liveVault?.vaultId == vid }) {
            return "\(item.name)/\(viewName)"
        }
        return viewName
    }

    func cloneView(fromView: String, newView: String, fromLayerId: String? = nil, vaultId: String? = nil) async {
        guard beginOperation("Cloning '\(fromView)' → '\(newView)'…") else { return }
        defer { endOperation() }
        var body: [String: Any] = ["source_view": fromView, "new_view": newView]
        if let lid = fromLayerId?.trimmingCharacters(in: .whitespacesAndNewlines), !lid.isEmpty {
            body["from_layer_id"] = lid
        }
        if let vid = resolvedVaultId(vaultId) {
            body["vault_id"] = vid
        }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/views/clone",
                method: "POST",
                body: body
            )
            if (resp["ok"] as? Bool) == true {
                selectedViewName = newView
                setFeedback("Cloned view '\(self.vaultViewLabel(vaultId, viewName: fromView))' -> '\(newView)'")
                await refreshStatus()
            } else {
                setFeedback((resp["error"] as? String) ?? "Clone failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    @discardableResult
    func deleteView(viewName: String, vaultId: String? = nil) async -> Bool {
        let targetVid = resolvedVaultId(vaultId)
        guard beginOperation("Deleting view '\(viewName)'…") else { return false }
        defer { endOperation() }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)\(vaultQuery(targetVid))",
                method: "DELETE"
            )
            if (resp["ok"] as? Bool) == true {
                if selectedViewName == viewName {
                    selectedViewName = "main"
                }
                setFeedback("Deleted view '\(self.vaultViewLabel(targetVid, viewName: viewName))'")
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Delete view failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    func fetchAvailableViews(vaultId: String?) async -> [String] {
        guard let vid = resolvedVaultId(vaultId) else { return [] }
        do {
            // sync_remote: refreshing the view list also syncs views with the remote drive.
            let q = vaultQuery(vid)
            let listPath = "/api/v1/views" + (q.isEmpty ? "?sync_remote=true" : q + "&sync_remote=true")
            let resp = try await requestJSON(path: listPath, longRunning: true)
            if let list = resp["data"] as? [[String: Any]] {
                let names = list.compactMap { $0["view_name"] as? String }
                return Array(Set(names)).sorted()
            }
        } catch {
            // Fall back to locally known views when offline or unreachable
        }
        return Array(Set(views.filter { $0.vaultId == vid }.map { $0.viewName })).sorted()
    }

    @discardableResult
    func resyncViewHead(viewName: String, vaultId: String? = nil) async -> Bool {
        guard beginOperation("Re-pulling remote head for '\(viewName)'…") else { return false }
        defer { endOperation() }
        let targetVid = resolvedVaultId(vaultId)
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)/resync-head\(vaultQuery(targetVid))",
                method: "POST",
                body: [:]
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Re-pulled remote head for '\(self.vaultViewLabel(targetVid, viewName: viewName))'")
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Head resync failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    public func isBackendSupported(_ backend: TarFSMountBackendOption) -> Bool {
        supportedMountBackends.contains(backend.rawValue)
    }

    public func effectiveBackend(for preferredRaw: String?) -> TarFSMountBackendOption {
        if let raw = preferredRaw,
           let opt = TarFSMountBackendOption(rawValue: raw),
           isBackendSupported(opt) {
            return opt
        }
        if let firstRaw = supportedMountBackends.first,
           let firstOpt = TarFSMountBackendOption(rawValue: firstRaw) {
            return firstOpt
        }
        return .projection
    }

    private func normalizeUnsupportedSavedBackends() {
        let fallback = effectiveBackend(for: nil).rawValue
        var changed = false
        for i in userConfig.vaults.indices {
            let raw = userConfig.vaults[i].mountBackend
            if let opt = TarFSMountBackendOption(rawValue: raw), isBackendSupported(opt) {
                continue
            }
            userConfig.vaults[i].mountBackend = fallback
            changed = true
        }
        if changed {
            try? configStore.save(userConfig)
        }
    }

    @discardableResult
    public func mountView(
        viewName: String,
        mountPoint: String,
        backend: TarFSMountBackendOption,
        readOnly: Bool,
        vaultId: String? = nil,
        onProgress: ((Double, String) -> Void)? = nil
    ) async -> Bool {
        guard isBackendSupported(backend) else {
            setFeedback(
                "Mount backend '\(backend.rawValue)' is not available; supported backends: \(supportedMountBackends.joined(separator: ", ")).",
                error: true
            )
            return false
        }
        guard beginOperation("Mounting '\(viewName)'…") else { return false }
        defer { endOperation() }
        let expMountPoint = expandPath(mountPoint)
        var body: [String: Any] = [
            "mount_point": expMountPoint,
            "mount_backend": backend.rawValue,
            "read_only": readOnly,
        ]
        if let vid = vaultId, !vid.isEmpty {
            body["vault_id"] = vid
        }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)/mount",
                method: "POST",
                body: body,
                onProgress: onProgress
            )
            if (resp["ok"] as? Bool) == true {
                let activeBackend = ((resp["data"] as? [String: Any])?["active_backend"] as? String) ?? backend.rawValue
                setFeedback("Mounted '\(self.vaultViewLabel(vaultId, viewName: viewName))' at \(expMountPoint) (\(activeBackend))")
                await refreshStatus()
                return true
            } else {
                if (resp["detached_poll"] as? Bool) != true {
                    setFeedback((resp["error"] as? String) ?? "Mount failed", error: true)
                }
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    @discardableResult
    public func unmountView(viewName: String, vaultId: String? = nil, lockIfLast: Bool = true, snapshotBeforeUnmount: Bool = true) async -> Bool {
        let viewSummary = views.first(where: {
            $0.viewName == viewName && (vaultId == nil || $0.vaultId == vaultId)
        })
        let targetVaultId = vaultId ?? viewSummary?.vaultId ?? ""
        let label = vaultViewLabel(targetVaultId.isEmpty ? nil : targetVaultId, viewName: viewName)
        guard beginOperation("Sealing & unmounting '\(label)'…") else { return false }
        defer { endOperation() }
        let vidQuery = targetVaultId.isEmpty ? "" : "?vault_id=\(targetVaultId.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? targetVaultId)"
        let isReadOnly = viewSummary?.readOnly ?? false
        do {
            var didAutoStash = false
            var stashedCount = 0
            if !isReadOnly && snapshotBeforeUnmount {
                let syncResp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/sync\(vidQuery)", method: "POST", body: [:])
                guard (syncResp["ok"] as? Bool) == true else {
                    setFeedback((syncResp["error"] as? String) ?? "Sync before unmount failed", error: true)
                    return false
                }
                let dirtyCount = (syncResp["data"] as? [String: Any])?["dirty_count"] as? Int ?? 0
                if dirtyCount > 0 {
                    activeOperation = "Uploading snapshot before unmount for '\(label)'…"
                    setFeedback("Uploading snapshot before unmount for '\(label)'…")
                    var snapBody: [String: Any] = ["message": "Unmount sync"]
                    if !targetVaultId.isEmpty {
                        snapBody["vault_id"] = targetVaultId
                    }
                    let snapResp = try? await runAsyncTask(path: "/api/v1/views/\(viewName)/snapshot", method: "POST", body: snapBody)
                    if (snapResp?["ok"] as? Bool) != true {
                        didAutoStash = true
                        stashedCount = dirtyCount
                        let snapErr = (snapResp?["error"] as? String) ?? "remote push failed"
                        NSLog("Snapshot before unmount failed for %@: %@. Auto-stashing encrypted locally.", label, snapErr)
                        activeOperation = "Remote push failed; encrypting local stash for '\(label)'…"
                    }
                }
            } else if !isReadOnly && !snapshotBeforeUnmount {
                didAutoStash = true
                stashedCount = viewSummary?.dirtyCount ?? 0
            }

            let unmountQuery: String
            if didAutoStash {
                unmountQuery = vidQuery.isEmpty ? "?stash_if_dirty=true" : "\(vidQuery)&stash_if_dirty=true"
            } else {
                unmountQuery = vidQuery
            }
            let resp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/unmount\(unmountQuery)", method: "POST", body: [:])
            if (resp["ok"] as? Bool) == true {
                let otherMountedForVault = views.contains {
                    $0.viewName != viewName && $0.mountPoint != nil && $0.vaultId == targetVaultId
                }
                if lockIfLast && !otherMountedForVault {
                    var lockBody: [String: Any] = [:]
                    if !targetVaultId.isEmpty {
                        lockBody["vault_id"] = targetVaultId
                    }
                    _ = try? await requestJSON(path: "/api/v1/vaults/lock", method: "POST", body: lockBody)
                }
                if didAutoStash {
                    let actualStashed = (resp["data"] as? [String: Any])?["stashed_count"] as? Int ?? stashedCount
                    setFeedback("Remote push failed; stashed \(actualStashed) dirty item(s) encrypted locally and unmounted '\(label)'")
                } else {
                    setFeedback(lockIfLast ? "Sealed, unmounted, and locked '\(label)'" : "Sealed and unmounted '\(label)'")
                }
                await refreshStatus()
                return true
            } else {
                setFeedback((resp["error"] as? String) ?? "Unmount failed", error: true)
                return false
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return false
        }
    }

    @discardableResult
    public func unmountAllMounts(snapshotBeforeUnmount: Bool = true) async -> Bool {
        var allOk = true
        let mounted = activeMountedViews
        for v in mounted {
            let ok = await unmountView(viewName: v.viewName, vaultId: v.vaultId, snapshotBeforeUnmount: snapshotBeforeUnmount)
            if !ok { allOk = false }
        }
        return allOk
    }

    public func syncMount(viewName: String, vaultId: String? = nil) async {
        let targetVaultId = resolvedVaultId(vaultId) ?? ""
        let label = vaultViewLabel(targetVaultId.isEmpty ? nil : targetVaultId, viewName: viewName)
        guard beginOperation("Synchronizing mount for '\(label)'…") else { return }
        defer { endOperation() }
        let vidQuery = targetVaultId.isEmpty ? "" : "?vault_id=\(targetVaultId.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? targetVaultId)"
        do {
            let resp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/sync\(vidQuery)", method: "POST", body: [:])
            if (resp["ok"] as? Bool) == true {
                setFeedback("Synchronized mount for '\(label)'")
                await refreshStatus()
                await loadDirty(viewName: viewName)
            } else {
                setFeedback((resp["error"] as? String) ?? "Sync failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    public func syncAllMounts() async {
        for v in activeMountedViews {
            await syncMount(viewName: v.viewName)
        }
    }

    func loadDirty(viewName: String, vaultId: String? = nil) async {
        do {
            let resp = try await requestJSON(path: "/api/v1/views/\(viewName)/dirty\(vaultQuery(vaultId))")
            if let dict = resp["data"] as? [String: [String: Any]] {
                let newDirty: [DirtyEntryItem] = dict.keys.sorted().map { path in
                    let info = dict[path]
                    let kind = (info?["change_kind"] as? String) ?? (info?["kind"] as? String) ?? info?.keys.first ?? "dirty"
                    return DirtyEntryItem(path: path, status: kind)
                }
                setIfChanged(\.dirtyEntries, newDirty)
            } else {
                setIfChanged(\.dirtyEntries, [])
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func takeSnapshot(viewName: String, message: String, force: Bool, vaultId: String? = nil) async {
        let label = vaultViewLabel(vaultId, viewName: viewName)
        guard beginOperation("Committing snapshot for '\(label)'…") else { return }
        defer { endOperation() }
        let targetVid = resolvedVaultId(vaultId)
        var body: [String: Any] = ["force": force]
        if let vid = targetVid {
            body["vault_id"] = vid
        }
        if !message.trimmingCharacters(in: .whitespaces).isEmpty {
            body["message"] = message
        }
        do {
            let resp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/snapshot", method: "POST", body: body)
            if (resp["ok"] as? Bool) == true {
                setFeedback("Committed snapshot on '\(label)'")
                await refreshStatus()
                await loadDirty(viewName: viewName, vaultId: targetVid)
                await loadLayers(viewName: viewName, vaultId: targetVid)
            } else {
                setFeedback((resp["error"] as? String) ?? "Snapshot failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    /// One-click workflow: sync local mount edits into staging, then commit an encrypted snapshot layer and upload it to cloud.
    func syncAndSnapshot(viewName: String, message: String, force: Bool, vaultId: String? = nil) async {
        let targetVid = resolvedVaultId(vaultId)
        let label = vaultViewLabel(targetVid, viewName: viewName)
        guard beginOperation("Syncing & uploading snapshot for '\(label)'…") else { return }
        defer { endOperation() }
        let vidQuery = targetVid.flatMap { vid in
            vid.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed).map { "?vault_id=\($0)" }
        } ?? ""
        do {
            let isMounted = views.contains {
                $0.viewName == viewName && (targetVid == nil || $0.vaultId == targetVid) && $0.mountPoint != nil
            }
            if isMounted {
                let syncResp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/sync\(vidQuery)", method: "POST", body: [:])
                guard (syncResp["ok"] as? Bool) == true else {
                    setFeedback((syncResp["error"] as? String) ?? "Sync failed", error: true)
                    return
                }
            }
            var body: [String: Any] = ["force": force]
            if let vid = targetVid {
                body["vault_id"] = vid
            }
            if !message.trimmingCharacters(in: .whitespaces).isEmpty {
                body["message"] = message
            }
            let snapResp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/snapshot", method: "POST", body: body)
            if (snapResp["ok"] as? Bool) == true {
                setFeedback("Committed snapshot & uploaded to cloud for '\(label)'")
                await refreshStatus()
                await loadDirty(viewName: viewName, vaultId: targetVid)
                await loadLayers(viewName: viewName, vaultId: targetVid)
            } else {
                setFeedback((snapResp["error"] as? String) ?? "Snapshot failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    public struct BackupCreateResult {
        public let backupDir: String
        public let verifiedLayers: Int
        public let manifestPath: String?
    }

    public struct BackupInspectionInfo {
        public let backupDir: String
        public let vaultId: String
        public let views: [String]
        public let layerCount: Int
        public let hasCompleteLayerPairs: Bool
        public let manifestAuthenticated: Bool
        public let untrustedManifestLayerCount: Int?
        public let untrustedManifestTimestamp: String?
    }

    public struct BackupDestinationCandidate {
        public let path: String
        public let label: String
        public let freeBytes: Int64?
    }

    public func scanBackupDestinations(homeDirectory: String? = nil) -> [BackupDestinationCandidate] {
        let fm = FileManager.default
        let home = homeDirectory ?? fm.homeDirectoryForCurrentUser.path
        var candidates: [BackupDestinationCandidate] = []
        var seen = Set<String>()

        func addCandidate(_ path: String, label: String) {
            let std = (path as NSString).standardizingPath
            guard !seen.contains(std) else { return }
            seen.insert(std)
            let attrs = try? fm.attributesOfFileSystem(forPath: fm.fileExists(atPath: std) ? std : home)
            let free = (attrs?[.systemFreeSize] as? NSNumber)?.int64Value
            candidates.append(BackupDestinationCandidate(path: std, label: label, freeBytes: free))
        }

        if let volumes = try? fm.contentsOfDirectory(atPath: "/Volumes") {
            for vol in volumes.sorted() {
                if vol.hasPrefix(".") { continue }
                let full = ("/Volumes" as NSString).appendingPathComponent(vol)
                let resolved = URL(fileURLWithPath: full).resolvingSymlinksInPath().path
                if resolved == "/" { continue }
                var isDir: ObjCBool = false
                if fm.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue {
                    addCandidate(full, label: "External Volume: \(vol) (\(full))")
                }
            }
        }

        let backupsDir = (home as NSString).appendingPathComponent("Backups")
        addCandidate(backupsDir, label: "Local Backups (~/Backups)")
        return candidates
    }

    public func scanLocalBackupVaults(homeDirectory: String? = nil) -> [String] {
        let fm = FileManager.default
        let home = homeDirectory ?? fm.homeDirectoryForCurrentUser.path
        var found: [String] = []
        var seen = Set<String>()

        func checkDir(_ dir: String) {
            let marker = (dir as NSString).appendingPathComponent("tarfs.vault")
            if fm.fileExists(atPath: marker) && !seen.contains(dir) {
                seen.insert(dir)
                found.append(dir)
            }
        }

        let backupsDir = (home as NSString).appendingPathComponent("Backups")
        if let entries = try? fm.contentsOfDirectory(atPath: backupsDir) {
            for entry in entries.sorted() {
                checkDir((backupsDir as NSString).appendingPathComponent(entry))
            }
        }

        if let volumes = try? fm.contentsOfDirectory(atPath: "/Volumes") {
            for vol in volumes.sorted() {
                if vol.hasPrefix(".") { continue }
                let volPath = ("/Volumes" as NSString).appendingPathComponent(vol)
                let resolved = URL(fileURLWithPath: volPath).resolvingSymlinksInPath().path
                if resolved == "/" { continue }
                checkDir(volPath)
                if let entries = try? fm.contentsOfDirectory(atPath: volPath) {
                    for entry in entries.sorted() {
                        if entry.hasPrefix(".") { continue }
                        checkDir((volPath as NSString).appendingPathComponent(entry))
                    }
                }
            }
        }

        return found
    }

    @discardableResult
    public func createBackup(
        viewName: String,
        destination: String,
        vaultId: String? = nil,
        onProgress: ((Double, String) -> Void)? = nil
    ) async -> BackupCreateResult? {
        let label = vaultViewLabel(vaultId, viewName: viewName)
        guard beginOperation("Creating backup for '\(label)'…") else { return nil }
        defer { endOperation() }
        var body: [String: Any] = [:]
        if let vid = resolvedVaultId(vaultId) {
            body["vault_id"] = vid
        }
        let expDest = expandPath(destination)
        if !expDest.isEmpty {
            body["destination"] = expDest
        }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(viewName)/backup",
                method: "POST",
                body: body,
                onProgress: onProgress
            )
            if (resp["ok"] as? Bool) == true {
                let data = resp["data"] as? [String: Any]
                let backupDir = (data?["synced_destination"] as? String)
                    ?? (data?["backup_dir"] as? String)
                    ?? expDest
                let verifiedLayers = (data?["verified_layers"] as? Int)
                    ?? (data?["layer_count"] as? Int)
                    ?? 0
                let manifestPath = (data?["backup_manifest_path"] as? String)
                    ?? (data?["manifest_path"] as? String)
                setFeedback("Backup complete for '\(label)'")
                return BackupCreateResult(
                    backupDir: backupDir,
                    verifiedLayers: verifiedLayers,
                    manifestPath: manifestPath
                )
            } else {
                setFeedback((resp["error"] as? String) ?? "Backup failed", error: true)
                return nil
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return nil
        }
    }

    public func inspectBackup(backupDir: String) async -> BackupInspectionInfo? {
        let expDir = expandPath(backupDir)
        guard !expDir.isEmpty else { return nil }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/vaults/inspect-backup",
                method: "POST",
                body: ["backup_dir": expDir]
            )
            guard (resp["ok"] as? Bool) == true, let data = resp["data"] as? [String: Any] else {
                let errMsg = (resp["error"] as? String) ?? "Failed to inspect backup"
                setFeedback(errMsg, error: true)
                return nil
            }
            return BackupInspectionInfo(
                backupDir: (data["backup_dir"] as? String) ?? expDir,
                vaultId: (data["vault_id"] as? String) ?? "",
                views: (data["views"] as? [String]) ?? [],
                layerCount: (data["layer_count"] as? Int) ?? 0,
                hasCompleteLayerPairs: (data["has_complete_layer_pairs"] as? Bool) ?? false,
                manifestAuthenticated: (data["manifest_authenticated"] as? Bool) ?? false,
                untrustedManifestLayerCount: data["untrusted_manifest_layer_count"] as? Int,
                untrustedManifestTimestamp: data["untrusted_manifest_timestamp"] as? String
            )
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return nil
        }
    }

    public func mountBackupDirectly(backupDir: String) {
        let expDir = expandPath(backupDir)
        guard !expDir.isEmpty else { return }
        addSessionVaultDir(expDir)
        var saved = userConfig.vaults.first(where: { expandPath($0.vaultDir) == expDir })
            ?? SavedVaultConfig(
                vaultId: URL(fileURLWithPath: expDir).lastPathComponent,
                vaultDir: expDir,
                cacheDir: defaultCacheDir(forVaultDir: expDir),
                mountPoint: defaultMountPoint(forVaultDir: expDir, viewName: "main"),
                mountBackend: effectiveBackend(for: nil).rawValue,
                activeView: "main",
                preferredAuthMethod: .keychainTouchId,
                opItemRef: "",
                customCliCmd: "",
                readOnly: true,
                autoUnlock: false,
                autoMount: false
            )
        saved.readOnly = true
        upsertSavedVault(saved)
        pendingUnlockVaultDir = expDir
        setFeedback("Registered backup vault at \(expDir) (read-only)")
        onNavigateToSection?(.mountVaults)
    }

    public func restoreBackupToCloud(
        backupDir: String,
        targetVaultName: String,
        passphrase: String?,
        useKeychain: Bool,
        onProgress: ((Double, String) -> Void)? = nil
    ) async -> String? {
        let trimmedName = targetVaultName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            setFeedback("Target vault name cannot be empty", error: true)
            return nil
        }
        guard beginOperation("Restoring backup to Cloud Drive as '\(trimmedName)'…") else { return nil }
        defer { endOperation() }

        let expBackup = expandPath(backupDir)
        let targetVaultDir = defaultVaultDir(vaultName: trimmedName)
        var body: [String: Any] = [
            "backup_dir": expBackup,
            "target_vault_dir": targetVaultDir,
            "use_keychain": useKeychain,
            "publish_to_remote": true,
            "unlock_after_restore": false
        ]
        if let pass = passphrase, !pass.isEmpty {
            body["passphrase"] = pass
        }
        if let remoteDir = configuredRemoteDir(forVaultDir: targetVaultDir) {
            body["remote_dir"] = remoteDir
        } else if let (cloudPayload, secret, oauthClientSecret) = configuredCloudRequestParams(vaultDir: targetVaultDir) {
            body["cloud"] = cloudPayload
            if !secret.isEmpty {
                body["cloud_secret"] = secret
            }
            if !oauthClientSecret.isEmpty {
                body["oauth_client_secret"] = oauthClientSecret
            }
        }

        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/vaults/restore",
                method: "POST",
                body: body,
                onProgress: onProgress
            )
            if (resp["ok"] as? Bool) == true {
                addSessionVaultDir(targetVaultDir)
                await scanForVaults()
                pendingUnlockVaultDir = targetVaultDir
                setFeedback("Restored backup vault to \(targetVaultDir)")
                onNavigateToSection?(.mountVaults)
                return targetVaultDir
            } else {
                setFeedback((resp["error"] as? String) ?? "Restore failed", error: true)
                return nil
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
            return nil
        }
    }

    func loadLayers(viewName: String, vaultId: String? = nil) async {
        do {
            let resp = try await requestJSON(path: "/api/v1/views/\(viewName)/layers\(vaultQuery(vaultId))")
            if let list = resp["data"] as? [[String: Any]] {
                layers = list.map { item in
                    let parents = (item["parents"] as? [String]) ?? []
                    let parentLabel = parents.isEmpty ? "(root)" : parents.joined(separator: ", ")
                    let headViews = (item["head_views"] as? [String]) ?? []
                    let label = (item["message"] as? String) ?? ""
                    let entryCount = (item["entry_count"] as? Int)
                        ?? ((item["entries"] as? [Any])?.count ?? 0)
                    let tarSize: UInt64?
                    if let num = item["tar_size"] as? NSNumber {
                        tarSize = num.uint64Value
                    } else {
                        tarSize = nil
                    }
                    return LayerEntryItem(
                        layerId: (item["layer_id"] as? String) ?? "",
                        parentId: parentLabel,
                        headViews: headViews,
                        label: label,
                        createdAt: (item["created_at"] as? String) ?? "",
                        entryCount: entryCount,
                        tarSize: tarSize
                    )
                }
            } else {
                layers = []
            }
            setFeedback("Loaded \(layers.count) layer(s) for '\(self.vaultViewLabel(vaultId, viewName: viewName))'")
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func compactView(viewName: String, layerIds: [String] = [], vaultId: String? = nil) async {
        guard beginOperation("Compacting layers for '\(viewName)'…") else { return }
        defer { endOperation() }
        let targetVid = resolvedVaultId(vaultId)
        var body: [String: Any] = [:]
        if !layerIds.isEmpty {
            body["layer_ids"] = layerIds
        }
        do {
            let resp = try await runAsyncTask(path: "/api/v1/views/\(viewName)/compact\(vaultQuery(targetVid))", method: "POST", body: body)
            if (resp["ok"] as? Bool) == true {
                if layerIds.isEmpty {
                    setFeedback("Compacted view '\(self.vaultViewLabel(targetVid, viewName: viewName))'")
                } else {
                    setFeedback("Compacted \(layerIds.count) selected layer(s) for '\(self.vaultViewLabel(targetVid, viewName: viewName))'")
                }
                await refreshStatus()
                await loadLayers(viewName: viewName, vaultId: targetVid)
            } else {
                setFeedback((resp["error"] as? String) ?? "Compaction failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func mergeView(targetView: String, sourceView: String, strategy: String, vaultId: String? = nil) async {
        guard beginOperation("Merging '\(sourceView)' into '\(targetView)'…") else { return }
        defer { endOperation() }
        let targetVid = resolvedVaultId(vaultId)
        var body: [String: Any] = ["source_view": sourceView, "conflict_strategy": strategy]
        if let vid = targetVid {
            body["vault_id"] = vid
        }
        do {
            let resp = try await runAsyncTask(
                path: "/api/v1/views/\(targetView)/merge",
                method: "POST",
                body: body
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Merged '\(sourceView)' into '\(self.vaultViewLabel(targetVid, viewName: targetView))'")
                await refreshStatus()
                await loadConflicts(viewName: targetView, vaultId: targetVid)
            } else {
                setFeedback((resp["error"] as? String) ?? "Merge failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func loadConflicts(viewName: String, vaultId: String? = nil) async {
        do {
            let resp = try await requestJSON(path: "/api/v1/views/\(viewName)/conflicts\(vaultQuery(vaultId))")
            if let dict = resp["data"] as? [String: Any] {
                let newConflicts: [ConflictEntryItem] = dict.keys.sorted().map { path in
                    let info = dict[path] as? [String: Any]
                    let kind = (info?["kind"] as? String) ?? "conflict"
                    let sourceView = (info?["source_view"] as? String) ?? "incoming"
                    let localEntry = info?["local_entry"] as? [String: Any]
                    let incomingEntry = info?["incoming_entry"] as? [String: Any]
                    let localStr: String
                    if let le = localEntry {
                        let sz = (le["size"] as? Int) ?? 0
                        localStr = "\(sz) bytes"
                    } else {
                        localStr = "deleted/absent"
                    }
                    let incomingStr: String
                    if let ie = incomingEntry {
                        let sz = (ie["size"] as? Int) ?? 0
                        incomingStr = "\(sz) bytes (from \(sourceView))"
                    } else {
                        incomingStr = "deleted/absent (from \(sourceView))"
                    }
                    return ConflictEntryItem(
                        path: path,
                        detail: kind,
                        localSummary: localStr,
                        incomingSummary: incomingStr
                    )
                }
                setIfChanged(\.conflicts, newConflicts)
            } else {
                setIfChanged(\.conflicts, [])
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func resolveConflict(viewName: String, path: String, strategy: String, vaultId: String? = nil) async {
        guard beginOperation("Resolving conflict '\(path)'…") else { return }
        defer { endOperation() }
        let targetVid = resolvedVaultId(vaultId)
        var body: [String: Any] = ["path": path, "strategy": strategy]
        if let vid = targetVid {
            body["vault_id"] = vid
        }
        do {
            let resp = try await requestJSON(
                path: "/api/v1/views/\(viewName)/resolve",
                method: "POST",
                body: body
            )
            if (resp["ok"] as? Bool) == true {
                setFeedback("Resolved '\(path)' using '\(strategy)'")
                await refreshStatus()
                await loadConflicts(viewName: viewName, vaultId: targetVid)
            } else {
                setFeedback((resp["error"] as? String) ?? "Resolve failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func cleanCache(vaultId: String? = nil) async {
        guard beginOperation("Cleaning local cache…") else { return }
        defer { endOperation() }
        do {
            let resp = try await runAsyncTask(path: "/api/v1/cache/clean\(vaultQuery(vaultId))", method: "POST", body: [:])
            if (resp["ok"] as? Bool) == true {
                setFeedback("Cache cleanup completed.")
            } else {
                setFeedback((resp["error"] as? String) ?? "Cache cleanup failed", error: true)
            }
        } catch {
            setFeedback(error.localizedDescription, error: true)
        }
    }

    func pruneStaleLeases() async {
        guard !isBusy else { return }
        var localPruned = 0
        await refreshStatus()
        for v in activeMountedViews {
            if let mp = v.mountPoint, !FileManager.default.fileExists(atPath: mp) {
                if await unmountView(viewName: v.viewName) {
                    localPruned += 1
                }
            }
        }
        guard beginOperation("Pruning stale mount leases…") else { return }
        defer { endOperation() }
        do {
            let resp = try await requestJSON(path: "/api/v1/vault/mounts/prune", method: "POST", body: [:])
            if (resp["ok"] as? Bool) == true {
                let remotePruned = ((resp["data"] as? [String: Any])?["pruned"] as? Int) ?? 0
                let total = localPruned + remotePruned
                setFeedback(total > 0 ? "Pruned \(total) stale mount lease(s)." : "No stale mount leases detected.")
            } else {
                setFeedback((resp["error"] as? String) ?? "Remote lease prune failed", error: true)
            }
        } catch {
            setFeedback(localPruned > 0 ? "Pruned \(localPruned) local mount(s); remote prune unavailable: \(error.localizedDescription)" : error.localizedDescription, error: localPruned == 0)
        }
    }

    func checkExtensions() {
        fskitRegistrationOutput = queryPluginkit(extensionPoint: "com.apple.fskit.fsmodule", missingHint: "No FSKit module registered. Enable in System Settings → Login Items & Extensions → File System Extensions.")
        fileProviderRegistrationOutput = queryPluginkit(extensionPoint: "com.apple.fileprovider-nonui", missingHint: "No File Provider extension registered.")
        finderSyncRegistrationOutput = queryPluginkit(extensionPoint: "com.apple.FinderSync", missingHint: "No Finder Sync extension registered.")
    }

    private func queryPluginkit(extensionPoint: String, missingHint: String) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/pluginkit")
        proc.arguments = ["-m", "-vv", "-p", extensionPoint]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let out = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return out.isEmpty ? missingHint : out
        } catch {
            return "Unable to query pluginkit: \(error.localizedDescription)"
        }
    }

    public func revealInFinder(_ path: String) {
        let expanded = (path as NSString).expandingTildeInPath
        NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: expanded)
    }

    func openDaemonLogs() {
        let logFile = runtimeDir.appendingPathComponent("tarfsd.log")
        if FileManager.default.fileExists(atPath: logFile.path) {
            NSWorkspace.shared.open(logFile)
        } else {
            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: runtimeDir.path)
        }
    }
}
