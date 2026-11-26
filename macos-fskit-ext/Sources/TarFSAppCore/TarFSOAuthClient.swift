import AppKit
import CryptoKit
import Foundation
import Network

struct OAuthSignInResult {
    let accessToken: String
    let refreshToken: String?
    let expiresIn: Int?
}

enum TarFSOAuthError: LocalizedError {
    case unsupportedProvider(String)
    case missingClientId(String)
    case cancelled
    case missingAuthCode
    case stateMismatch
    case tokenExchangeFailed(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedProvider(let p):
            return "Interactive OAuth sign-in is only supported for gdrive and onedrive (got '\(p)')."
        case .missingClientId(let envKey):
            return "OAuth Client ID is required. Set \(envKey) or enter your OAuth Client ID in Cloud Drive settings."
        case .cancelled:
            return "Browser sign-in was cancelled."
        case .missingAuthCode:
            return "OAuth callback did not contain an authorization code."
        case .stateMismatch:
            return "OAuth state mismatch; possible CSRF or stale session."
        case .tokenExchangeFailed(let msg):
            return "OAuth token exchange failed: \(msg)"
        }
    }
}

private final class LoopbackOAuthListener {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "com.tarfs.oauth.loopback")
    private var completed = false
    private let onCallback: (Result<URL, Error>) -> Void

    private init(listener: NWListener, onCallback: @escaping (Result<URL, Error>) -> Void) {
        self.listener = listener
        self.onCallback = onCallback
    }

    static func start(
        callbackPath: String,
        onCallback: @escaping (Result<URL, Error>) -> Void
    ) async throws -> (LoopbackOAuthListener, UInt16) {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let nwListener = try NWListener(using: params)
        let server = LoopbackOAuthListener(listener: nwListener, onCallback: onCallback)

        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            var resumed = false
            nwListener.stateUpdateHandler = { state in
                guard !resumed else { return }
                switch state {
                case .ready:
                    if let p = nwListener.port?.rawValue, p > 0 {
                        resumed = true
                        continuation.resume(returning: p)
                    } else {
                        resumed = true
                        nwListener.cancel()
                        continuation.resume(throwing: TarFSOAuthError.tokenExchangeFailed("Failed to bind loopback OAuth port"))
                    }
                case .failed(let err):
                    resumed = true
                    nwListener.cancel()
                    continuation.resume(throwing: TarFSOAuthError.tokenExchangeFailed("Loopback listener failed: \(err.localizedDescription)"))
                case .cancelled:
                    resumed = true
                    continuation.resume(throwing: TarFSOAuthError.cancelled)
                default:
                    break
                }
            }
            nwListener.newConnectionHandler = { [weak server] conn in
                server?.handleConnection(conn, callbackPath: callbackPath)
            }
            nwListener.start(queue: server.queue)
        }
        return (server, port)
    }

    func cancel() {
        queue.async { [weak self] in
            guard let self = self, !self.completed else { return }
            self.completed = true
            self.listener.cancel()
        }
    }

    private func handleConnection(_ conn: NWConnection, callbackPath: String) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, _, _ in
            guard let self = self else {
                conn.cancel()
                return
            }
            guard let data = data,
                  let text = String(data: data, encoding: .utf8),
                  let firstLine = text.components(separatedBy: "\r\n").first else {
                self.sendHTTP(conn, status: "400 Bad Request", body: "<html><body><h2>Invalid request</h2></body></html>")
                return
            }
            let parts = firstLine.split(separator: " ", maxSplits: 2)
            guard parts.count >= 2, parts[0] == "GET" else {
                self.sendHTTP(conn, status: "405 Method Not Allowed", body: "<html><body><h2>Method not allowed</h2></body></html>")
                return
            }
            let target = String(parts[1])
            guard target.hasPrefix(callbackPath) else {
                self.sendHTTP(conn, status: "404 Not Found", body: "<html><body><h2>Not found</h2></body></html>")
                return
            }
            let portVal = self.listener.port?.rawValue ?? 0
            guard let url = URL(string: "http://127.0.0.1:\(portVal)\(target)") else {
                self.sendHTTP(conn, status: "400 Bad Request", body: "<html><body><h2>Malformed callback URL</h2></body></html>")
                return
            }
            self.sendHTTP(
                conn,
                status: "200 OK",
                body: "<html><body style=\"font-family:-apple-system,sans-serif;padding:32px\"><h2>TarFS sign-in complete</h2><p>You can close this tab and return to TarFS.</p></body></html>"
            )
            if !self.completed {
                self.completed = true
                self.listener.cancel()
                self.onCallback(.success(url))
            }
        }
    }

    private func sendHTTP(_ conn: NWConnection, status: String, body: String) {
        let bodyData = Data(body.utf8)
        let header = "HTTP/1.1 \(status)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(header.utf8)
        payload.append(bodyData)
        conn.send(content: payload, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }
}

@MainActor
final class TarFSOAuthClient: NSObject {
    private struct OAuthSessionParams {
        let provider: String
        let clientId: String
        let clientSecret: String?
        let redirectUri: String
        let tokenEndpoint: String
        let verifier: String
        let state: String
        let authURL: URL
    }

    private static var activeLoopbackListener: LoopbackOAuthListener?

    private weak var anchorWindow: NSWindow?

    init(anchorWindow: NSWindow?) {
        self.anchorWindow = anchorWindow
        super.init()
    }

    private static func providerMetadata(
        provider: String,
        clientIdOverride: String?,
        clientSecretOverride: String?
    ) throws -> (authEndpoint: String, tokenEndpoint: String, scope: String, callbackPath: String, clientId: String, clientSecret: String?) {
        let authEndpoint: String
        let tokenEndpoint: String
        let scope: String
        let callbackPath: String
        let envKey: String
        let secretEnvKey: String

        switch provider {
        case "gdrive", "google_drive":
            authEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
            tokenEndpoint = "https://oauth2.googleapis.com/token"
            scope = "https://www.googleapis.com/auth/drive.file"
            callbackPath = "/oauth2redirect/google"
            envKey = "TARFS_GDRIVE_CLIENT_ID"
            secretEnvKey = "TARFS_GDRIVE_CLIENT_SECRET"
        case "onedrive", "one_drive":
            authEndpoint = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
            tokenEndpoint = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
            scope = "Files.ReadWrite offline_access"
            callbackPath = "/oauth2redirect/microsoft"
            envKey = "TARFS_ONEDRIVE_CLIENT_ID"
            secretEnvKey = "TARFS_ONEDRIVE_CLIENT_SECRET"
        default:
            throw TarFSOAuthError.unsupportedProvider(provider)
        }

        let trimmedOverride = (clientIdOverride ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let clientId = !trimmedOverride.isEmpty
            ? trimmedOverride
            : (ProcessInfo.processInfo.environment[envKey] ?? "")
        guard !clientId.isEmpty else {
            throw TarFSOAuthError.missingClientId(envKey)
        }
        let trimmedSecret = (clientSecretOverride ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let envSecret = (ProcessInfo.processInfo.environment[secretEnvKey] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let clientSecret: String? = !trimmedSecret.isEmpty ? trimmedSecret : (!envSecret.isEmpty ? envSecret : nil)
        return (authEndpoint, tokenEndpoint, scope, callbackPath, clientId, clientSecret)
    }

    private static func buildSessionParams(
        provider: String,
        meta: (authEndpoint: String, tokenEndpoint: String, scope: String, callbackPath: String, clientId: String, clientSecret: String?),
        port: UInt16
    ) -> OAuthSessionParams {
        let redirectUri = "http://127.0.0.1:\(port)\(meta.callbackPath)"
        let verifier = randomBase64Url(byteCount: 32)
        let challenge = base64UrlSha256(verifier)
        let state = randomBase64Url(byteCount: 16)

        var comps = URLComponents(string: meta.authEndpoint)!
        var queryItems = [
            URLQueryItem(name: "client_id", value: meta.clientId),
            URLQueryItem(name: "redirect_uri", value: redirectUri),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: meta.scope),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state),
        ]
        if provider == "gdrive" || provider == "google_drive" {
            queryItems.append(URLQueryItem(name: "access_type", value: "offline"))
            queryItems.append(URLQueryItem(name: "prompt", value: "consent"))
        }
        comps.queryItems = queryItems
        return OAuthSessionParams(
            provider: provider,
            clientId: meta.clientId,
            clientSecret: meta.clientSecret,
            redirectUri: redirectUri,
            tokenEndpoint: meta.tokenEndpoint,
            verifier: verifier,
            state: state,
            authURL: comps.url!
        )
    }

    static func prepareLoopbackSignIn(
        provider: String,
        clientIdOverride: String? = nil,
        clientSecretOverride: String? = nil,
        completion: @escaping @MainActor (Result<OAuthSignInResult, Error>) -> Void
    ) async throws -> URL {
        activeLoopbackListener?.cancel()
        activeLoopbackListener = nil

        let meta = try providerMetadata(
            provider: provider,
            clientIdOverride: clientIdOverride,
            clientSecretOverride: clientSecretOverride
        )
        var capturedParams: OAuthSessionParams?
        let (listener, port) = try await LoopbackOAuthListener.start(callbackPath: meta.callbackPath) { outcome in
            Task { @MainActor in
                activeLoopbackListener = nil
                switch outcome {
                case .failure(let err):
                    completion(.failure(err))
                case .success(let callbackURL):
                    guard let params = capturedParams else {
                        completion(.failure(TarFSOAuthError.missingAuthCode))
                        return
                    }
                    do {
                        let result = try await exchangeCallbackURL(callbackURL, params: params)
                        completion(.success(result))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
        let params = buildSessionParams(provider: provider, meta: meta, port: port)
        capturedParams = params
        activeLoopbackListener = listener
        return params.authURL
    }

    func signIn(
        provider: String,
        clientIdOverride: String? = nil,
        clientSecretOverride: String? = nil
    ) async throws -> OAuthSignInResult {
        try await withCheckedThrowingContinuation { continuation in
            Task { @MainActor in
                do {
                    var resumed = false
                    let authURL = try await Self.prepareLoopbackSignIn(
                        provider: provider,
                        clientIdOverride: clientIdOverride,
                        clientSecretOverride: clientSecretOverride
                    ) { result in
                        guard !resumed else { return }
                        resumed = true
                        continuation.resume(with: result)
                    }
                    if !NSWorkspace.shared.open(authURL) {
                        Self.activeLoopbackListener?.cancel()
                        Self.activeLoopbackListener = nil
                        if !resumed {
                            resumed = true
                            continuation.resume(throwing: TarFSOAuthError.tokenExchangeFailed("Failed to open default browser"))
                        }
                        return
                    }
                    // Prevent indefinite hang if the user closes the browser tab without completing login
                    Task { @MainActor in
                        try? await Task.sleep(nanoseconds: 300_000_000_000)
                        guard !resumed else { return }
                        resumed = true
                        Self.activeLoopbackListener?.cancel()
                        Self.activeLoopbackListener = nil
                        continuation.resume(throwing: TarFSOAuthError.tokenExchangeFailed("Browser sign-in timed out after 5 minutes"))
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func exchangeCallbackURL(_ callbackURL: URL, params: OAuthSessionParams) async throws -> OAuthSignInResult {
        let cbComps = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)
        if let errDesc = cbComps?.queryItems?.first(where: { $0.name == "error" })?.value, !errDesc.isEmpty {
            throw TarFSOAuthError.tokenExchangeFailed(errDesc)
        }
        let cbState = cbComps?.queryItems?.first(where: { $0.name == "state" })?.value
        guard cbState == params.state else {
            throw TarFSOAuthError.stateMismatch
        }
        guard let code = cbComps?.queryItems?.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
            throw TarFSOAuthError.missingAuthCode
        }

        var tokenReq = URLRequest(url: URL(string: params.tokenEndpoint)!)
        tokenReq.httpMethod = "POST"
        tokenReq.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var formComps = URLComponents()
        var formItems = [
            URLQueryItem(name: "client_id", value: params.clientId),
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "redirect_uri", value: params.redirectUri),
            URLQueryItem(name: "code_verifier", value: params.verifier),
        ]
        if let cs = params.clientSecret, !cs.isEmpty {
            formItems.append(URLQueryItem(name: "client_secret", value: cs))
        }
        formComps.queryItems = formItems
        tokenReq.httpBody = formComps.percentEncodedQuery?.data(using: .utf8)

        let (data, resp) = try await URLSession.shared.data(for: tokenReq)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let msg = String(data: data, encoding: .utf8) ?? "HTTP error"
            throw TarFSOAuthError.tokenExchangeFailed(msg)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let accessToken = json["access_token"] as? String,
              !accessToken.isEmpty else {
            throw TarFSOAuthError.tokenExchangeFailed("Missing access_token in response")
        }
        return OAuthSignInResult(
            accessToken: accessToken,
            refreshToken: json["refresh_token"] as? String,
            expiresIn: json["expires_in"] as? Int
        )
    }

    private static func randomBase64Url(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return base64UrlEncode(Data(bytes))
    }

    private static func base64UrlSha256(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return base64UrlEncode(Data(digest))
    }

    private static func base64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
