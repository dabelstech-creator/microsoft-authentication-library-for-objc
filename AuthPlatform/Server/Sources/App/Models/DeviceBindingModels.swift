import Fluent
import Foundation

final class DeviceCredential: Model, @unchecked Sendable {
    static let schema = "device_credentials"

    @ID(key: .id) var id: UUID?
    @Field(key: "user_id") var userID: UUID
    @Field(key: "credential_type") var credentialType: String
    @Field(key: "credential_id") var credentialID: String
    @Field(key: "public_key") var publicKey: String
    @Field(key: "algorithm") var algorithm: String
    @OptionalField(key: "display_name") var displayName: String?
    @OptionalField(key: "platform") var platform: String?
    @OptionalField(key: "client_version") var clientVersion: String?
    @Field(key: "sign_count") var signCount: Int
    @Field(key: "attestation_level") var attestationLevel: String
    @Timestamp(key: "created_at", on: .create) var createdAt: Date?
    @OptionalField(key: "last_used_at") var lastUsedAt: Date?
    @OptionalField(key: "revoked_at") var revokedAt: Date?

    init() {}
}

final class DeviceBindingChallenge: Model, @unchecked Sendable {
    static let schema = "device_binding_challenges"

    @ID(key: .id) var id: UUID?
    @Field(key: "user_id") var userID: UUID
    @Field(key: "operation") var operation: String
    @Field(key: "challenge") var challenge: String
    @Field(key: "client_type") var clientType: String
    @OptionalField(key: "display_name") var displayName: String?
    @OptionalField(key: "device_credential_id") var deviceCredentialID: UUID?
    @OptionalField(key: "http_method") var httpMethod: String?
    @OptionalField(key: "http_path") var httpPath: String?
    @Field(key: "expires_at") var expiresAt: Date
    @OptionalField(key: "consumed_at") var consumedAt: Date?
    @Timestamp(key: "created_at", on: .create) var createdAt: Date?

    init() {}
}
