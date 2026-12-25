import CoreSpotlight
import Foundation
import UniformTypeIdentifiers

final class AuthPlatformSpotlightIndexExtension: CSIndexExtensionRequestHandler {
    private let identifier = "authplatform.developer.device-security"
    private let domain = "com.dabelstech.authplatform.developer"

    override func searchableIndex(
        _ searchableIndex: CSSearchableIndex,
        reindexAllSearchableItemsWithAcknowledgementHandler acknowledgementHandler: @escaping () -> Void
    ) {
        searchableIndex.indexSearchableItems([makeDeveloperItem()]) { _ in
            acknowledgementHandler()
        }
    }

    override func searchableIndex(
        _ searchableIndex: CSSearchableIndex,
        reindexSearchableItemsWithIdentifiers identifiers: [String],
        acknowledgementHandler: @escaping () -> Void
    ) {
        let items = identifiers.contains(identifier) ? [makeDeveloperItem()] : []
        guard !items.isEmpty else {
            acknowledgementHandler()
            return
        }
        searchableIndex.indexSearchableItems(items) { _ in
            acknowledgementHandler()
        }
    }

    private func makeDeveloperItem() -> CSSearchableItem {
        let attributes = CSSearchableItemAttributeSet(contentType: .text)
        attributes.title = "AuthPlatform device security"
        attributes.contentDescription = "Open AuthPlatform to review device enrollment, sign-in, and security diagnostics."
        attributes.keywords = ["AuthPlatform", "device security", "passkeys", "device binding"]
        return CSSearchableItem(
            uniqueIdentifier: identifier,
            domainIdentifier: domain,
            attributeSet: attributes
        )
    }
}
