import Foundation
import AppKit

/// Action identifiers matching `tarfs-mount` (`com.tarfs.action.*`).
public enum TarFSExtensionAction: String, CaseIterable, Codable {
    case snapshot = "com.tarfs.action.snapshot"
    case backup = "com.tarfs.action.backup"
    case cloneView = "com.tarfs.action.clone"
    case mergeView = "com.tarfs.action.merge"
    case resolveLocal = "com.tarfs.action.resolve.local"
    case resolveIncoming = "com.tarfs.action.resolve.incoming"
    case resolveBoth = "com.tarfs.action.resolve.both"
}

/// Request sent to `tarfsd` REST API or C-FFI bridge when a user clicks a Finder custom action
/// or triggers a volume synchronize in macOS FSKit / FileProvider.
public struct TarFSActionRequest: Codable {
    public let action_id: String
    public let view_name: String
    public let item_path: String?
    public let parameter: String?

    public init(
        action: TarFSExtensionAction,
        viewName: String,
        itemPath: String? = nil,
        parameter: String? = nil
    ) {
        self.action_id = action.rawValue
        self.view_name = viewName
        self.item_path = itemPath
        self.parameter = parameter
    }
}

/// Response returned from `tarfsd` or `tarfs-mount`.
public struct TarFSActionResponse: Codable {
    public let ok: Bool
    public let message: String
    public let badge_status: String?
}

/// File metadata entry returned by TarFS daemon.
public struct TarFSFileInfo: Codable, Equatable, Sendable {
    public let name: String
    public let path: String
    public let size: UInt64
    public let mode: UInt32
    public let mtime_sec: Int64
    public let is_dir: Bool
    public let status: String

    public init(
        name: String,
        path: String,
        size: UInt64,
        mode: UInt32,
        mtime_sec: Int64,
        is_dir: Bool,
        status: String = "clean"
    ) {
        self.name = name
        self.path = path
        self.size = size
        self.mode = mode
        self.mtime_sec = mtime_sec
        self.is_dir = is_dir
        self.status = status
    }
}

/// Detailed file attributes for FSKit item lookup and Darwin vattr translation.
public struct TarFSFileAttributes: Codable, Equatable, Sendable {
    public let name: String
    public let path: String
    public let size: UInt64
    public let mode: UInt32
    public let mtime_sec: Int64
    public let is_dir: Bool
    public let status: String

    public init(
        name: String,
        path: String,
        size: UInt64,
        mode: UInt32,
        mtime_sec: Int64,
        is_dir: Bool,
        status: String = "clean"
    ) {
        self.name = name
        self.path = path
        self.size = size
        self.mode = mode
        self.mtime_sec = mtime_sec
        self.is_dir = is_dir
        self.status = status
    }
}

struct TarFSFileListResponse: Codable {
    let ok: Bool
    let data: [TarFSFileInfo]?
    let error: String?
}

struct TarFSFileAttrResponse: Codable {
    let ok: Bool
    let data: TarFSFileAttributes?
    let error: String?
}

private final class LoopbackExtensionTLSDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust,
           challenge.protectionSpace.host == "127.0.0.1"
               || challenge.protectionSpace.host == "localhost"
               || challenge.protectionSpace.host == "::1" {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

/// Client used by macOS `FSKit` (`FSUnaryFileSystem`), `FileProvider` (`NSFileProviderCustomAction`),
/// and `FinderSync` (`FIFinderSync`) extensions to invoke Snapshot, Backup, Clone, and Merge actions
/// on the local `tarfsd` daemon (`https://127.0.0.1:7860`).
public final class TarFSDaemonClient: @unchecked Sendable {
    public let baseURL: URL
    private let session: URLSession

    public init(baseURL: URL = URL(string: "https://127.0.0.1:7860")!) {
        self.baseURL = baseURL
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        self.session = URLSession(configuration: cfg, delegate: LoopbackExtensionTLSDelegate(), delegateQueue: nil)
    }

    /// Invoke a custom filesystem extension action (Snapshot, Backup, Clone, Merge, Resolve Conflict).
    public func performExtensionAction(_ request: TarFSActionRequest) async throws -> TarFSActionResponse {
        let url = baseURL.appendingPathComponent("/api/v1/extension/action")
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "POST"
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        urlRequest.httpBody = try JSONEncoder().encode(request)

        let (data, _) = try await session.data(for: urlRequest)
        return try JSONDecoder().decode(TarFSActionResponse.self, from: data)
    }

    private func viewEndpointURL(viewName: String, suffix: String) -> URL {
        baseURL
            .appendingPathComponent("api/v1/views")
            .appendingPathComponent(viewName)
            .appendingPathComponent(suffix)
    }

    /// Query sync badge status ("clean", "dirty", or "conflict") for an item path in a view.
    public func queryBadge(viewName: String, itemPath: String) async throws -> String {
        let url = viewEndpointURL(viewName: viewName, suffix: "files").appending(queryItems: [
            URLQueryItem(name: "path", value: itemPath)
        ])
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "GET"

        let (data, _) = try await session.data(for: urlRequest)
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ok = json["ok"] as? Bool, ok,
           let entries = json["data"] as? [[String: Any]],
           let first = entries.first,
           let status = first["status"] as? String {
            return status.lowercased()
        }
        return "clean"
    }

    /// List directory contents in a view.
    public func listFiles(viewName: String, dirPath: String = "") async throws -> [TarFSFileInfo] {
        var urlComponents = URLComponents(url: viewEndpointURL(viewName: viewName, suffix: "files"), resolvingAgainstBaseURL: false)!
        if !dirPath.isEmpty {
            urlComponents.queryItems = [URLQueryItem(name: "path", value: dirPath)]
        }
        guard let url = urlComponents.url else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: "Invalid URL for listFiles"])
        }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "GET"

        let (data, response) = try await session.data(for: urlRequest)
        if let http = response as? HTTPURLResponse, http.statusCode >= 400 {
            throw NSError(domain: "com.tarfs.extension", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        let decoded = try JSONDecoder().decode(TarFSFileListResponse.self, from: data)
        guard decoded.ok, let files = decoded.data else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: decoded.error ?? "Failed to list files"])
        }
        return files
    }

    /// Query metadata and attributes for an item path in a view.
    public func getFileAttributes(viewName: String, itemPath: String) async throws -> TarFSFileAttributes {
        var urlComponents = URLComponents(url: viewEndpointURL(viewName: viewName, suffix: "attr"), resolvingAgainstBaseURL: false)!
        urlComponents.queryItems = [URLQueryItem(name: "path", value: itemPath)]
        guard let url = urlComponents.url else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: "Invalid URL for getFileAttributes"])
        }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "GET"

        let (data, response) = try await session.data(for: urlRequest)
        if let http = response as? HTTPURLResponse, http.statusCode >= 400 {
            throw NSError(domain: "com.tarfs.extension", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        let decoded = try JSONDecoder().decode(TarFSFileAttrResponse.self, from: data)
        guard decoded.ok, let attr = decoded.data else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: decoded.error ?? "Failed to get file attributes"])
        }
        return attr
    }

    /// Read an on-demand chunk of file bytes from VFS (64 KiB chunks by default).
    public func readFileChunk(viewName: String, itemPath: String, offset: UInt64, size: Int = 65536) async throws -> Data {
        var urlComponents = URLComponents(url: viewEndpointURL(viewName: viewName, suffix: "read"), resolvingAgainstBaseURL: false)!
        urlComponents.queryItems = [
            URLQueryItem(name: "path", value: itemPath),
            URLQueryItem(name: "offset", value: String(offset)),
            URLQueryItem(name: "size", value: String(size)),
        ]
        guard let url = urlComponents.url else {
            throw NSError(domain: "com.tarfs.extension", code: -1, userInfo: [NSLocalizedDescriptionKey: "Invalid URL for readFileChunk"])
        }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "GET"

        let (data, response) = try await session.data(for: urlRequest)
        if let http = response as? HTTPURLResponse, http.statusCode >= 400 {
            throw NSError(domain: "com.tarfs.extension", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return data
    }

    /// Build the macOS Finder contextual menu items for a mounted TarFS view.
    public func buildFinderContextMenuLabels(isConflictedItem: Bool) -> [(title: String, action: TarFSExtensionAction)] {
        var items: [(String, TarFSExtensionAction)] = [
            ("Take TarFS Snapshot...", .snapshot),
            ("Backup Vault to Cloud...", .backup),
            ("Clone Mount View...", .cloneView),
            ("Merge Another View into This Mount...", .mergeView),
        ]
        if isConflictedItem {
            items.append(("Resolve Conflict: Keep Local Version", .resolveLocal))
            items.append(("Resolve Conflict: Take Incoming Version", .resolveIncoming))
            items.append(("Resolve Conflict: Keep Both Versions", .resolveBoth))
        }
        return items
    }
}
