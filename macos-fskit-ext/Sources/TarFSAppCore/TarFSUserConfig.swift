import Foundation
import LocalAuthentication
import Security

public enum CloudDriveMode: String, Codable, CaseIterable {
    case syncFolder = "sync_folder"
    case directApi = "direct_api"
}

public enum VaultAuthMethod: String, Codable, CaseIterable {
    case keychainTouchId = "keychain_touch_id"
    case passphrase = "passphrase"
    case onePassword = "onepassword"
    case customCli = "custom_cli"

    public var displayName: String {
        switch self {
        case .keychainTouchId: return "macOS Keychain (with Touch ID)"
        case .passphrase: return "Vault Passphrase (Slot 0)"
        case .onePassword: return "1Password CLI (op)"
        case .customCli: return "Custom CLI / Hardware Token"
        }
    }
}

public struct CloudDriveConfig: Codable, Equatable {
    public var mode: CloudDriveMode = .syncFolder
    public var syncFolderPath: String = ""
    public var syncClient: String = "Auto-Detect"
    public var provider: String = "gdrive"
    public var namespace: String = "TarFS"
    public var accountLabel: String = ""
    public var oauthClientId: String? = nil
    public var s3Endpoint: String = ""
    public var s3Region: String = "us-east-1"
    public var s3Bucket: String = ""
    public var s3Prefix: String = "tarfs/"
    public var s3AccessKeyId: String = ""
    public init() {}
}

public struct SavedVaultConfig: Codable, Identifiable, Equatable {
    public var id: String { vaultId }
    public var vaultId: String
    public var vaultDir: String
    public var cacheDir: String
    public var mountPoint: String
    public var mountBackend: String
    public var activeView: String
    public var preferredAuthMethod: VaultAuthMethod
    public var opItemRef: String
    public var customCliCmd: String
    public var readOnly: Bool
    public var autoUnlock: Bool
    public var autoMount: Bool

    public init(
        vaultId: String,
        vaultDir: String,
        cacheDir: String,
        mountPoint: String,
        mountBackend: String = "projection",
        activeView: String = "main",
        preferredAuthMethod: VaultAuthMethod = .passphrase,
        opItemRef: String = "",
        customCliCmd: String = "",
        readOnly: Bool = false,
        autoUnlock: Bool = false,
        autoMount: Bool = false
    ) {
        self.vaultId = vaultId
        self.vaultDir = vaultDir
        self.cacheDir = cacheDir
        self.mountPoint = mountPoint
        self.mountBackend = mountBackend
        self.activeView = activeView
        self.preferredAuthMethod = preferredAuthMethod
        self.opItemRef = opItemRef
        self.customCliCmd = customCliCmd
        self.readOnly = readOnly
        self.autoUnlock = autoUnlock
        self.autoMount = autoMount
    }
}

public struct DaemonSettingsConfig: Codable, Equatable {
    public var bindAddress: String = "127.0.0.1:7860"
    public var runtimeDir: String = "~/.local/run"
    public var cacheEvictionThresholdMb: Int = 2048
    public init() {}
}

public struct StartupSettingsConfig: Codable, Equatable {
    public var launchAtLogin: Bool = false
    public var startMinimized: Bool = false
    public var autoUnlockOnLaunch: Bool = false
    public var requireTouchIdForMountEdits: Bool = false
    public init() {}
}

public struct TarFSUserConfig: Codable, Equatable {
    public var version: Int = 1
    public var cloudDrive: CloudDriveConfig = CloudDriveConfig()
    public var vaults: [SavedVaultConfig] = []
    public var daemon: DaemonSettingsConfig = DaemonSettingsConfig()
    public var startup: StartupSettingsConfig = StartupSettingsConfig()
    public init() {}
}

/// Manages non-secret user configuration (`config.json`) and bootstrap path pointer in `UserDefaults`.
/// Secrets (passphrases, OAuth refresh tokens, S3 secret keys) are never stored in `config.json`.
public final class TarFSConfigStore {
    static let defaultConfigURL: URL = {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("TarFS", isDirectory: true).appendingPathComponent("config.json")
    }()

    private static let configPathDefaultsKey = "com.tarfs.desktop.configFilePath"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    var configFileURL: URL {
        if let customPath = defaults.string(forKey: Self.configPathDefaultsKey), !customPath.isEmpty {
            return URL(fileURLWithPath: customPath)
        }
        return Self.defaultConfigURL
    }

    var configExists: Bool {
        FileManager.default.fileExists(atPath: configFileURL.path)
    }

    func load() -> TarFSUserConfig? {
        let url = configFileURL
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        guard let data = try? Data(contentsOf: url) else {
            return nil
        }
        return try? JSONDecoder().decode(TarFSUserConfig.self, from: data)
    }

    func save(_ config: TarFSUserConfig) throws {
        let url = configFileURL
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config)
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    func setConfigFileURL(_ newURL: URL, migrateExisting: Bool) throws {
        let oldURL = configFileURL
        if migrateExisting && oldURL.path != newURL.path && FileManager.default.fileExists(atPath: oldURL.path) {
            let dir = newURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            if FileManager.default.fileExists(atPath: newURL.path) {
                try FileManager.default.removeItem(at: newURL)
            }
            try FileManager.default.copyItem(at: oldURL, to: newURL)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: newURL.path)
        }
        defaults.set(newURL.path, forKey: Self.configPathDefaultsKey)
    }

    func resetToDefaultPath(migrateExisting: Bool) throws {
        let oldURL = configFileURL
        let defURL = Self.defaultConfigURL
        if migrateExisting && oldURL.path != defURL.path && FileManager.default.fileExists(atPath: oldURL.path) {
            let dir = defURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            if FileManager.default.fileExists(atPath: defURL.path) {
                try FileManager.default.removeItem(at: defURL)
            }
            try FileManager.default.copyItem(at: oldURL, to: defURL)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: defURL.path)
        }
        defaults.removeObject(forKey: Self.configPathDefaultsKey)
    }
}

/// Keychain & LocalAuthentication helper so secrets never touch `config.json`.
public enum TarFSKeychainHelper {
    private static let service = "com.tarfs.desktop"

    /// Session-scoped XOR-scrambled secret cache so Keychain items are not re-prompted repeatedly.
    /// Plaintext bytes are XORed against a per-process 32-byte random pad and zeroed on eviction.
    public final class ScrambledSecretCache: @unchecked Sendable {
        private let lock = NSLock()
        private let pad: [UInt8]
        private var entries: [String: [UInt8]] = [:]

        public init() {
            var buf = [UInt8](repeating: 0, count: 32)
            _ = SecRandomCopyBytes(kSecRandomDefault, buf.count, &buf)
            self.pad = buf
        }

        public func set(_ secret: String, for account: String) {
            let plain = Array(secret.utf8)
            var masked = [UInt8](repeating: 0, count: plain.count)
            for i in 0..<plain.count {
                masked[i] = plain[i] ^ pad[i % pad.count]
            }
            lock.lock()
            if var old = entries[account] {
                for i in 0..<old.count { old[i] = 0 }
            }
            entries[account] = masked
            lock.unlock()
        }

        public func get(account: String) -> String? {
            lock.lock()
            let masked = entries[account]
            lock.unlock()
            guard let masked = masked else { return nil }
            var plain = [UInt8](repeating: 0, count: masked.count)
            for i in 0..<masked.count {
                plain[i] = masked[i] ^ pad[i % pad.count]
            }
            defer {
                for i in 0..<plain.count { plain[i] = 0 }
            }
            return String(bytes: plain, encoding: .utf8)
        }

        public func contains(account: String) -> Bool {
            lock.lock()
            let exists = entries[account] != nil
            lock.unlock()
            return exists
        }

        public func remove(account: String) {
            lock.lock()
            if var old = entries.removeValue(forKey: account) {
                for i in 0..<old.count { old[i] = 0 }
            }
            lock.unlock()
        }

        public func clear() {
            lock.lock()
            for (_, var buf) in entries {
                for i in 0..<buf.count { buf[i] = 0 }
            }
            entries.removeAll()
            lock.unlock()
        }
    }

    private static let sessionCache = ScrambledSecretCache()

    public static func clearSessionCache() {
        sessionCache.clear()
    }

    public static func storeSecret(_ secret: String, account: String) -> Bool {
        guard let data = secret.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)

        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let ok = SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
        if ok {
            sessionCache.set(secret, for: account)
        }
        return ok
    }

    static func hasSecret(account: String) -> Bool {
        if sessionCache.contains(account: account) {
            return true
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    public static func readSecret(account: String) -> String? {
        if let cached = sessionCache.get(account: account) {
            return cached
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data,
              let decoded = String(data: data, encoding: .utf8) else {
            return nil
        }
        sessionCache.set(decoded, for: account)
        return decoded
    }

    static func deleteSecret(account: String) {
        sessionCache.remove(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Prompts macOS Touch ID / Mac login password using `LocalAuthentication`.
    static func authenticateOwner(reason: String) async -> Bool {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            return false
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
                continuation.resume(returning: success)
            }
        }
    }
}
