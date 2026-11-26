import Foundation
import FileProvider
import UniformTypeIdentifiers

/// Dataless virtual item representing a file or directory in a TarFS view under Apple FileProvider.
public class TarFSFileProviderItem: NSObject, NSFileProviderItem {
    public let itemIdentifier: NSFileProviderItemIdentifier
    public let parentItemIdentifier: NSFileProviderItemIdentifier
    public let filename: String
    public let contentType: UTType
    public let documentSize: NSNumber?
    public let contentModificationDate: Date?
    public let capabilities: NSFileProviderItemCapabilities
    public let fileSystemFlags: NSFileProviderFileSystemFlags
    public let isDataless: Bool

    public init(
        info: TarFSFileInfo,
        parentIdentifier: NSFileProviderItemIdentifier = .rootContainer
    ) {
        self.itemIdentifier = NSFileProviderItemIdentifier(info.path)
        self.parentItemIdentifier = parentIdentifier
        self.filename = info.name
        self.contentType = info.is_dir ? .folder : (UTType(filenameExtension: (info.name as NSString).pathExtension) ?? .data)
        self.documentSize = info.is_dir ? nil : NSNumber(value: info.size)
        self.contentModificationDate = Date(timeIntervalSince1970: TimeInterval(info.mtime_sec))
        var caps: NSFileProviderItemCapabilities = [.allowsReading]
        if !info.is_dir {
            caps.insert(.allowsWriting)
            caps.insert(.allowsRenaming)
            caps.insert(.allowsDeleting)
        }
        self.capabilities = caps
        var flags: NSFileProviderFileSystemFlags = []
        if (info.mode & 0o111) != 0 {
            flags.insert(.userExecutable)
        }
        self.fileSystemFlags = flags
        self.isDataless = !info.is_dir
        super.init()
    }

    public init(
        identifier: NSFileProviderItemIdentifier,
        parentIdentifier: NSFileProviderItemIdentifier,
        filename: String,
        isDir: Bool,
        size: UInt64 = 0,
        mtimeSec: Int64 = 0
    ) {
        self.itemIdentifier = identifier
        self.parentItemIdentifier = parentIdentifier
        self.filename = filename
        self.contentType = isDir ? .folder : (UTType(filenameExtension: (filename as NSString).pathExtension) ?? .data)
        self.documentSize = isDir ? nil : NSNumber(value: size)
        self.contentModificationDate = Date(timeIntervalSince1970: TimeInterval(mtimeSec))
        self.capabilities = isDir ? [.allowsReading] : [.allowsReading, .allowsWriting, .allowsRenaming, .allowsDeleting]
        self.fileSystemFlags = []
        self.isDataless = !isDir
        super.init()
    }
}

/// Directory enumerator for Apple FileProvider domain coordinating with `tarfsd`.
public class TarFSFileProviderEnumerator: NSObject, NSFileProviderEnumerator {
    public let containerItemIdentifier: NSFileProviderItemIdentifier
    public let viewName: String
    public let daemonClient: TarFSDaemonClient

    public init(
        containerItemIdentifier: NSFileProviderItemIdentifier,
        viewName: String,
        daemonClient: TarFSDaemonClient
    ) {
        self.containerItemIdentifier = containerItemIdentifier
        self.viewName = viewName
        self.daemonClient = daemonClient
        super.init()
    }

    public func invalidate() {}

    public func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        let dirPath = (containerItemIdentifier == .rootContainer || containerItemIdentifier == .workingSet)
            ? ""
            : containerItemIdentifier.rawValue

        Task {
            do {
                let files = try await daemonClient.listFiles(viewName: viewName, dirPath: dirPath)
                let items: [NSFileProviderItemProtocol] = files.map { file in
                    TarFSFileProviderItem(info: file, parentIdentifier: containerItemIdentifier)
                }
                observer.didEnumerate(items)
                observer.finishEnumerating(upTo: nil)
            } catch {
                observer.finishEnumeratingWithError(error)
            }
        }
    }
}

/// FileProvider extension serving dataless placeholder items, handling on-demand chunk hydration
/// via `fetchContents`, and translating Finder custom action events (`com.tarfs.action.*`).
public class TarFSFileProviderExtension: NSObject {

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

    /// Return an enumerator for the given container (e.g. root container or subfolder).
    public func enumerator(for containerItemIdentifier: NSFileProviderItemIdentifier, viewName: String? = nil) throws -> TarFSFileProviderEnumerator {
        let view = viewName ?? defaultViewName
        return TarFSFileProviderEnumerator(
            containerItemIdentifier: containerItemIdentifier,
            viewName: view,
            daemonClient: daemonClient
        )
    }

    /// Return metadata for an item identified by NSFileProviderItemIdentifier.
    public func item(for identifier: NSFileProviderItemIdentifier, viewName: String? = nil) async throws -> TarFSFileProviderItem {
        let view = viewName ?? defaultViewName
        if identifier == .rootContainer {
            return TarFSFileProviderItem(
                identifier: .rootContainer,
                parentIdentifier: .rootContainer,
                filename: view,
                isDir: true
            )
        }
        let path = identifier.rawValue
        let attr = try await daemonClient.getFileAttributes(viewName: view, itemPath: path)
        let parentPath = (path as NSString).deletingLastPathComponent
        let parentIdentifier = (parentPath.isEmpty || parentPath == "/")
            ? NSFileProviderItemIdentifier.rootContainer
            : NSFileProviderItemIdentifier(parentPath)

        let info = TarFSFileInfo(
            name: attr.name,
            path: attr.path,
            size: attr.size,
            mode: attr.mode,
            mtime_sec: attr.mtime_sec,
            is_dir: attr.is_dir,
            status: attr.status
        )
        return TarFSFileProviderItem(info: info, parentIdentifier: parentIdentifier)
    }

    /// On-demand chunk hydration: streams 64 KiB decrypted chunks directly from `tarfsd` into a temporary file
    /// without requiring full vault materialization on disk.
    public func fetchContents(
        for itemIdentifier: NSFileProviderItemIdentifier,
        viewName: String? = nil
    ) async throws -> URL {
        let view = viewName ?? defaultViewName
        let itemPath = itemIdentifier.rawValue
        let attr = try await daemonClient.getFileAttributes(viewName: view, itemPath: itemPath)

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("TarFS-Hydration-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let destinationURL = tempDir.appendingPathComponent(attr.name)

        let chunkSize: UInt64 = 65536 // 64 KiB chunks
        var currentOffset: UInt64 = 0
        let totalSize = attr.size

        FileManager.default.createFile(atPath: destinationURL.path, contents: nil)
        let fileHandle = try FileHandle(forWritingTo: destinationURL)
        defer {
            try? fileHandle.close()
        }

        while currentOffset < totalSize {
            let bytesToRead = Int(min(chunkSize, totalSize - currentOffset))
            let chunk = try await daemonClient.readFileChunk(
                viewName: view,
                itemPath: itemPath,
                offset: currentOffset,
                size: bytesToRead
            )
            if chunk.isEmpty {
                break
            }
            try fileHandle.write(contentsOf: chunk)
            currentOffset += UInt64(chunk.count)
        }

        return destinationURL
    }

    /// Execute custom FileProvider action for a targeted item.
    public func performAction(identifier: String, itemIdentifier: NSFileProviderItemIdentifier, viewName: String) async throws -> TarFSActionResponse {
        guard let action = TarFSExtensionAction(rawValue: identifier) else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: "Unknown action identifier: \(identifier)"])
        }

        let itemPath = itemIdentifier.rawValue == NSFileProviderItemIdentifier.rootContainer.rawValue ? "" : itemIdentifier.rawValue
        let request = TarFSActionRequest(action: action, viewName: viewName, itemPath: itemPath)
        return try await daemonClient.performExtensionAction(request)
    }
}
