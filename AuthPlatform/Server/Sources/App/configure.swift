import Fluent
import FluentPostgresDriver
import Vapor

func configure(_ app: Application) async throws {
    guard let databaseURL = Environment.get("DATABASE_URL"), !databaseURL.isEmpty else {
        throw Abort(.internalServerError, reason: "DATABASE_URL must be configured as a PostgreSQL URL.")
    }

    try app.databases.use(.postgres(url: databaseURL), as: .psql)

    app.http.server.configuration.hostname = Environment.get("HOST") ?? "127.0.0.1"
    app.http.server.configuration.port = Environment.get("PORT").flatMap(Int.init) ?? 8080

    // Browser access is disabled unless an exact HTTPS origin is explicitly configured.
    // This keeps existing native/server clients unchanged and avoids wildcard CORS.
    if let configuredOrigin = Environment.get("AUTH_WEB_ORIGIN")?
        .trimmingCharacters(in: .whitespacesAndNewlines),
       !configuredOrigin.isEmpty {
        guard let originURL = URL(string: configuredOrigin),
              originURL.scheme == "https",
              originURL.host != nil,
              originURL.path.isEmpty || originURL.path == "/",
              originURL.query == nil,
              originURL.fragment == nil
        else {
            throw Abort(.internalServerError, reason: "AUTH_WEB_ORIGIN must be an exact HTTPS origin without a path, query, or fragment.")
        }

        let cors = CORSMiddleware(configuration: .init(
            allowedOrigin: .custom(originURL.origin),
            allowedMethods: [.GET, .POST, .OPTIONS],
            allowedHeaders: [.accept, .authorization, .contentType, .origin],
            allowCredentials: false,
            cacheExpiration: 300
        ))
        app.middleware.use(cors, at: .beginning)
    }

    app.migrations.add(CreateIdentitySchema())
    app.migrations.add(AddRefreshTokenHistory())
    app.migrations.add(AddAuthSecurityTables())
    app.middleware.use(AuthRateLimitMiddleware(maximumRequests: 120, windowSeconds: 60))
    try routes(app)
}
