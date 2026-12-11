import Foundation

struct AuthTokenResponse: Decodable, Sendable {
    let userID: UUID
    let accessToken: String
    let refreshToken: String
    let tokenType: String
    let accessTokenExpiresIn: Int
    let emailVerified: Bool
}
struct UserProfile: Decodable, Sendable {
    let userID: UUID
    let email: String
    let emailVerified: Bool
}
enum APIClientError: LocalizedError {
    case invalidBaseURL
    case invalidResponse
    case rejected(Int, String)
    var errorDescription: String? {
        switch self {
        case .invalidBaseURL: "Use an HTTPS AuthPlatform API URL. HTTP is allowed only for localhost development."
        case .invalidResponse: "The AuthPlatform API returned an invalid response."
        case let .rejected(code, message): "Request failed (HTTP \(code)): \(message)"
        }
    }
}
enum APIEndpointValidator {
    static func validate(_ value: String) throws -> URL {
        guard let c = URLComponents(string: value.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = c.scheme?.lowercased(), let host = c.host?.lowercased(),
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1", "::1"].contains(host)),
              let url = c.url else { throw APIClientError.invalidBaseURL }
        return url
    }
}
struct APIClient: Sendable {
    let baseURL: URL
    private let session: URLSession
    init(baseURL: URL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
    }
    func login(email: String, password: String) async throws -> AuthTokenResponse {
        try await send(path: "/v1/auth/login", method: "POST", body: LoginRequest(email: email, password: password), as: AuthTokenResponse.self)
    }
    func refresh(refreshToken: String) async throws -> AuthTokenResponse {
        try await send(path: "/v1/auth/refresh", method: "POST", body: RefreshRequest(refreshToken: refreshToken), as: AuthTokenResponse.self)
    }
    func profile(accessToken: String) async throws -> UserProfile {
        try await send(path: "/v1/users/me", method: "GET", accessToken: accessToken, as: UserProfile.self)
    }
    func logout(refreshToken: String) async throws {
        var request = URLRequest(url: endpoint("/v1/auth/logout"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(RefreshRequest(refreshToken: refreshToken))
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw APIClientError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            let error = try? JSONDecoder().decode(ErrorResponse.self, from: data)
            throw APIClientError.rejected(http.statusCode, error?.reason ?? error?.message ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode))
        }
        // The Vapor logout route intentionally returns HTTP 204 with no JSON body.
    }
    private func send<Body: Encodable, Response: Decodable>(
        path: String, method: String, body: Body? = nil, accessToken: String? = nil, as type: Response.Type
    ) async throws -> Response {
        var request = URLRequest(url: endpoint(path))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(body)
        }
        if let accessToken { request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw APIClientError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            let error = try? JSONDecoder().decode(ErrorResponse.self, from: data)
            throw APIClientError.rejected(http.statusCode, error?.reason ?? error?.message ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode))
        }
        return try JSONDecoder().decode(type, from: data)
    }
    private func send<Response: Decodable>(
        path: String, method: String, accessToken: String? = nil, as type: Response.Type
    ) async throws -> Response {
        var request = URLRequest(url: endpoint(path))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let accessToken { request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw APIClientError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            let error = try? JSONDecoder().decode(ErrorResponse.self, from: data)
            throw APIClientError.rejected(http.statusCode, error?.reason ?? error?.message ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode))
        }
        return try JSONDecoder().decode(type, from: data)
    }
    private func endpoint(_ path: String) -> URL { URL(string: path, relativeTo: baseURL)!.absoluteURL }
}
private struct LoginRequest: Encodable { let email: String; let password: String }
private struct RefreshRequest: Encodable { let refreshToken: String }
private struct ErrorResponse: Decodable { let reason: String?; let message: String? }
