import Fluent
import SQLKit

struct AddDeviceBinding: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema(DeviceCredential.schema)
            .id()
            .field("user_id", .uuid, .required, .references(User.schema, "id", onDelete: .cascade))
            .field("credential_type", .string, .required)
            .field("credential_id", .string, .required)
            .field("public_key", .string, .required)
            .field("algorithm", .string, .required)
            .field("display_name", .string)
            .field("platform", .string)
            .field("client_version", .string)
            .field("sign_count", .int, .required)
            .field("attestation_level", .string, .required)
            .field("created_at", .datetime)
            .field("last_used_at", .datetime)
            .field("revoked_at", .datetime)
            .unique(on: "credential_type", "credential_id")
            .create()

        guard let sql = database as? SQLDatabase else {
            throw AddDeviceBindingMigrationError.requiresSQLDatabase
        }
        try await sql.raw("""
            CREATE INDEX IF NOT EXISTS idx_device_credentials_user_revoked
            ON device_credentials (user_id, revoked_at)
            """).run()

        try await database.schema(DeviceBindingChallenge.schema)
            .id()
            .field("user_id", .uuid, .required, .references(User.schema, "id", onDelete: .cascade))
            .field("operation", .string, .required)
            .field("challenge", .string, .required)
            .field("client_type", .string, .required)
            .field("display_name", .string)
            .field("device_credential_id", .uuid, .references(DeviceCredential.schema, "id", onDelete: .cascade))
            .field("http_method", .string)
            .field("http_path", .string)
            .field("expires_at", .datetime, .required)
            .field("consumed_at", .datetime)
            .field("created_at", .datetime)
            .unique(on: "challenge")
            .create()

        try await database.schema(AuthSession.schema)
            .field("device_credential_id", .uuid, .references(DeviceCredential.schema, "id", onDelete: .setNull))
            .update()
    }

    func revert(on database: Database) async throws {
        guard let sql = database as? SQLDatabase else {
            throw AddDeviceBindingMigrationError.requiresSQLDatabase
        }
        try await sql.raw("DROP INDEX IF EXISTS idx_device_credentials_user_revoked").run()

        try await database.schema(AuthSession.schema)
            .deleteField("device_credential_id")
            .update()
        try await database.schema(DeviceBindingChallenge.schema).delete()
        try await database.schema(DeviceCredential.schema).delete()
    }
}

private enum AddDeviceBindingMigrationError: Error {
    case requiresSQLDatabase
}
