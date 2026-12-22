import Fluent

struct AddOneDriveAccountEmail: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema(OneDriveConnection.schema)
            .field("account_email", .string)
            .update()
    }

    func revert(on database: Database) async throws {
        try await database.schema(OneDriveConnection.schema)
            .deleteField("account_email")
            .update()
    }
}
