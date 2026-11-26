import Foundation
import AppKit

#if canImport(FSKit)
import FSKit

/// macOS 15.4+ FSKit Unary File System Extension bridging volume lifecycle,
/// item lookup, attribute queries, 64 KiB chunked on-demand reads, and directory streaming to `tarfsd`.
@available(macOS 15.4, *)
public class TarFSKitExtension: FSUnaryFileSystem {

    public var daemonClient: TarFSDaemonClient
    public var defaultViewName: String

    public init(daemonClient: TarFSDaemonClient = TarFSDaemonClient(), defaultViewName: String = "main") {
        self.daemonClient = daemonClient
        self.defaultViewName = defaultViewName
        super.init()
    }

    /// Lookup a single child item by name in a parent directory.
    public func lookupItem(named name: String, inDirectory dirPath: String = "", viewName: String? = nil) async throws -> TarFSFileInfo {
        let view = viewName ?? defaultViewName
        let fullPath = dirPath.isEmpty ? name : "\(dirPath.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/\(name)"
        let attr = try await daemonClient.getFileAttributes(viewName: view, itemPath: fullPath)
        return TarFSFileInfo(
            name: attr.name,
            path: attr.path,
            size: attr.size,
            mode: attr.mode,
            mtime_sec: attr.mtime_sec,
            is_dir: attr.is_dir,
            status: attr.status
        )
    }

    /// Get item attributes for Darwin vattr translation.
    public func getAttributes(forPath itemPath: String, viewName: String? = nil) async throws -> TarFSFileAttributes {
        let view = viewName ?? defaultViewName
        return try await daemonClient.getFileAttributes(viewName: view, itemPath: itemPath)
    }

    /// Read on-demand decrypted chunks (64 KiB) without materializing full file to disk.
    public func read(itemPath: String, offset: UInt64, size: Int = 65536, viewName: String? = nil) async throws -> Data {
        let view = viewName ?? defaultViewName
        return try await daemonClient.readFileChunk(viewName: view, itemPath: itemPath, offset: offset, size: size)
    }

    /// Stream directory contents for FSKit virtual volume readdir enumeration.
    public func readDirectory(atPath dirPath: String = "", viewName: String? = nil) async throws -> [TarFSFileInfo] {
        let view = viewName ?? defaultViewName
        return try await daemonClient.listFiles(viewName: view, dirPath: dirPath)
    }

    /// Synchronize volume modifications with TarFS daemon backend.
    public func synchronizeVolume(viewName: String? = nil) async throws -> TarFSActionResponse {
        let view = viewName ?? defaultViewName
        let req = TarFSActionRequest(action: .snapshot, viewName: view, parameter: "FSKit Volume Synchronize")
        return try await daemonClient.performExtensionAction(req)
    }

    /// Trigger cloud backup for the volume.
    public func backupVolume(viewName: String? = nil) async throws -> TarFSActionResponse {
        let view = viewName ?? defaultViewName
        let req = TarFSActionRequest(action: .backup, viewName: view)
        return try await daemonClient.performExtensionAction(req)
    }
}
#else
/// Fallback implementation for pre-macOS 15 environments without FSKit framework.
public class TarFSKitExtension: NSObject {
    public var daemonClient: TarFSDaemonClient
    public var defaultViewName: String

    public override init() {
        self.daemonClient = TarFSDaemonClient()
        self.defaultViewName = "main"
        super.init()
    }

    public init(daemonClient: TarFSDaemonClient = TarFSDaemonClient(), defaultViewName: String = "main") {
        self.daemonClient = daemonClient
        self.defaultViewName = defaultViewName
        super.init()
    }

    public func lookupItem(named name: String, inDirectory dirPath: String = "", viewName: String? = nil) async throws -> TarFSFileInfo {
        let view = viewName ?? defaultViewName
        let fullPath = dirPath.isEmpty ? name : "\(dirPath.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/\(name)"
        let attr = try await daemonClient.getFileAttributes(viewName: view, itemPath: fullPath)
        return TarFSFileInfo(
            name: attr.name,
            path: attr.path,
            size: attr.size,
            mode: attr.mode,
            mtime_sec: attr.mtime_sec,
            is_dir: attr.is_dir,
            status: attr.status
        )
    }

    public func getAttributes(forPath itemPath: String, viewName: String? = nil) async throws -> TarFSFileAttributes {
        let view = viewName ?? defaultViewName
        return try await daemonClient.getFileAttributes(viewName: view, itemPath: itemPath)
    }

    public func read(itemPath: String, offset: UInt64, size: Int = 65536, viewName: String? = nil) async throws -> Data {
        let view = viewName ?? defaultViewName
        return try await daemonClient.readFileChunk(viewName: view, itemPath: itemPath, offset: offset, size: size)
    }

    public func readDirectory(atPath dirPath: String = "", viewName: String? = nil) async throws -> [TarFSFileInfo] {
        let view = viewName ?? defaultViewName
        return try await daemonClient.listFiles(viewName: view, dirPath: dirPath)
    }

    public func synchronizeVolume(viewName: String? = nil) async throws -> TarFSActionResponse {
        let view = viewName ?? defaultViewName
        let req = TarFSActionRequest(action: .snapshot, viewName: view, parameter: "Volume Synchronize")
        return try await daemonClient.performExtensionAction(req)
    }

    public func backupVolume(viewName: String? = nil) async throws -> TarFSActionResponse {
        let view = viewName ?? defaultViewName
        let req = TarFSActionRequest(action: .backup, viewName: view)
        return try await daemonClient.performExtensionAction(req)
    }
}
#endif
