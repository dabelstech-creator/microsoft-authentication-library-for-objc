import Crypto
import Fluent
import Foundation
import SQLKit
import Vapor

func authRateLimitRequiresUserBucket(for path: String) -> Bool {
    switch path {
    case "/v1/devices/registration-challenge",
         "/v1/devices/register",
         "/v1/devices/proof-challenge":
        return true
    default:
        return false
    }
}

func authRateLimitUserBucket(userID: UUID, method: String, path: String) -> String {
    let identity = "user:\(userID.uuidString.lowercased()):\(method):\(path)"
    return SHA256.hash(data: Data(identity.utf8))
        .map { String(format: "%02x", $0) }.joined()
}

func authRateLimit(for path: String, fallback: Int) -> Int {
    switch path {
    case "/v1/auth/login": return min(fallback, 10)
    case "/v1/auth/register": return min(fallback, 5)
    case "/v1/auth/password/forgot", "/v1/auth/verification/request": return min(fallback, 3)
    case "/v1/auth/password/reset", "/v1/auth/verify-email": return min(fallback, 5)
    case "/v1/auth/refresh": return min(fallback, 30)
    case "/v1/auth/workos/exchange", "/v1/auth/workos/link": return min(fallback, 10)
    case "/v1/devices/registration-challenge": return min(fallback, 10)
    case "/v1/devices/register": return min(fallback, 5)
    case "/v1/devices/proof-challenge": return min(fallback, 30)
    default:
        if path.hasPrefix("/v1/oidc/") || path.hasPrefix("/v1/passkeys/") {
            return min(fallback, 20)
        }
        return fallback
    }
}

private func authRateLimitCount(
    bucket: String,
    sql: SQLDatabase,
    windowSeconds: Int
) async throws -> Int {
    let rows = try await sql.raw("""
        INSERT INTO auth_rate_limits (id, bucket_key, window_started_at, request_count)
        VALUES (\(bind: UUID()), \(bind: bucket), NOW(), 1)
        ON CONFLICT (bucket_key) DO UPDATE SET
          request_count = CASE
            WHEN auth_rate_limits.window_started_at <= NOW() - (\(bind: windowSeconds) * INTERVAL '1 second') THEN 1
            ELSE auth_rate_limits.request_count + 1
          END,
          window_started_at = CASE
            WHEN auth_rate_limits.window_started_at <= NOW() - (\(bind: windowSeconds) * INTERVAL '1 second') THEN NOW()
            ELSE auth_rate_limits.window_started_at
          END
        RETURNING request_count
        """).all()

    guard let row = rows.first,
          let count = try? row.decode(column: "request_count", as: Int.self)
    else {
        throw Abort(.internalServerError, reason: "Unable to evaluate request rate limit.")
    }
    return count
}

private func authenticatedRateLimitUserID(for request: Request) async throws -> UUID? {
    guard let authorization = request.headers.first(name: .authorization),
          authorization.lowercased().hasPrefix("bearer ")
    else { return nil }

    let token = String(authorization.dropFirst(7)).trimmingCharacters(in: .whitespaces)
    guard !token.isEmpty else { return nil }
    let digest = SHA256.hash(data: Data(token.utf8))
        .map { String(format: "%02x", $0) }.joined()

    guard let session = try await AuthSession.query(on: request.db)
        .filter(\.$accessTokenHash == digest)
        .filter(\.$revokedAt == nil)
        .first(),
          session.accessExpiresAt > Date()
    else { return nil }
    return session.userID
}

/// PostgreSQL-backed fixed-window limiter shared by all application instances.
struct AuthRateLimitMiddleware: AsyncMiddleware {
    let maximumRequests: Int
    let windowSeconds: Int

    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        if request.url.path == "/health" || request.url.path == "/v1/auth/capabilities" {
            return try await next.respond(to: request)
        }

        guard let sql = request.db as? SQLDatabase else {
            throw Abort(.internalServerError, reason: "Rate limiting requires the PostgreSQL SQL driver.")
        }

        let client = request.remoteAddress?.ipAddress ?? "unknown"
        let routeKey = "\(request.method.rawValue):\(request.url.path)"
        let ipIdentity = "ip:\(client):\(routeKey)"
        let ipBucket = SHA256.hash(data: Data(ipIdentity.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let requestLimit = authRateLimit(for: request.url.path, fallback: maximumRequests)

        // Always enforce the per-IP bucket, including unauthenticated requests.
        let ipCount = try await authRateLimitCount(
            bucket: ipBucket, sql: sql, windowSeconds: windowSeconds
        )
        guard ipCount <= requestLimit else {
            var headers = HTTPHeaders()
            headers.add(name: "Retry-After", value: String(windowSeconds))
            return Response(status: .tooManyRequests, headers: headers)
        }

        // Device challenge and registration limits also apply per account, so
        // distributing requests across IP addresses cannot evade the limit.
        if authRateLimitRequiresUserBucket(for: request.url.path),
           let userID = try await authenticatedRateLimitUserID(for: request) {
            let userBucket = authRateLimitUserBucket(
                userID: userID, method: request.method.rawValue, path: request.url.path
            )
            let userCount = try await authRateLimitCount(
                bucket: userBucket, sql: sql, windowSeconds: windowSeconds
            )
            guard userCount <= requestLimit else {
                var headers = HTTPHeaders()
                headers.add(name: "Retry-After", value: String(windowSeconds))
                return Response(status: .tooManyRequests, headers: headers)
            }
        }

        return try await next.respond(to: request)
    }
}
