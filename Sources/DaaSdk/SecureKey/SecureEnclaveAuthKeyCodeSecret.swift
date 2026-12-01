// Copyright (c) 2026, Circle Internet Group, Inc. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import Foundation
import Security

/// The add-a-device code secrets kept for one AuthKey.
struct AuthKeyCodeSecrets: Equatable, Sendable {
    /// A secret already sent for approval, and the request it was sent for.
    struct Sent: Equatable, Sendable {
        let secret: Data
        let requestId: String
    }

    /// The secret the key's next registration seals. Never sent.
    var unsent: Data?
    /// The last secret sent for approval. It is never sealed again.
    var sent: Sent?

    var isEmpty: Bool {
        unsent == nil && sent == nil
    }

    /// The unsent secret, minting one when there is none.
    mutating func unsentSecret() throws -> Data {
        if let unsent {
            return unsent
        }
        let secret = try DaaSecureRandom.bytes(count: AuthKeyCodeSecretCodec.byteCount)
        unsent = secret
        return secret
    }

    /// Record the unsent `secret` as sent for `requestId` and mint a new
    /// unsent one. `true` without a change when `secret` is already sent for
    /// `requestId`. `false`, with nothing changed, when another secret is
    /// already sent for `requestId` (Circle keeps one seal per request, so
    /// that secret is the only one that can match it) or when `secret` is
    /// not the unsent secret.
    mutating func markSent(_ secret: Data, requestId: String) throws -> Bool {
        let sent = Sent(secret: secret, requestId: requestId)
        if self.sent == sent {
            return true
        }
        guard self.sent?.requestId != requestId, unsent == secret else {
            return false
        }
        // Drawn before any change: if randomness fails, the secret stays
        // unsent and is not recorded as sent.
        let next = try DaaSecureRandom.bytes(count: AuthKeyCodeSecretCodec.byteCount)
        self.sent = sent
        unsent = next
        return true
    }

    /// The sent secret, if it was sent for `requestId`.
    func sentSecret(requestId: String) -> Data? {
        sent?.requestId == requestId ? sent?.secret : nil
    }

    /// Remove `secret`, whether it is the unsent or the sent one.
    mutating func remove(_ secret: Data) {
        if unsent == secret {
            unsent = nil
        }
        if sent?.secret == secret {
            sent = nil
        }
    }
}

/// The code secret record stored beside an AuthKey:
///
/// ```text
/// v1:codeSecret:<unsent>,<sent>,<requestId>:<keyBinding>
/// ```
///
/// `<unsent>` and `<sent>` are standard Base64 of 32 bytes, or empty when
/// absent; `<requestId>` is the canonical UUID `<sent>` was sent for, or
/// empty with it.
///
/// Unlike the protection and registration records, a record that cannot be
/// trusted is not an error. A lost secret only means a new request, so a
/// record that does not decode, or that belongs to another key, reads as no
/// secrets and is replaced on the next write.
enum AuthKeyCodeSecretCodec {
    static let byteCount = 32
    private static let version = "v1"
    private static let kind = "codeSecret"

    static func encode(_ secrets: AuthKeyCodeSecrets, keyBinding: String) -> Data {
        let fields = [
            secrets.unsent?.base64EncodedString() ?? "",
            secrets.sent?.secret.base64EncodedString() ?? "",
            secrets.sent?.requestId ?? ""
        ].joined(separator: ",")
        return Data("\(version):\(kind):\(fields):\(keyBinding)".utf8)
    }

    /// The secrets `record` holds for the key `keyBinding` names, or `nil`
    /// when there is no record, it does not decode, it holds no secret, or it
    /// belongs to another key.
    static func decode(_ record: Data?, keyBinding: String) -> AuthKeyCodeSecrets? {
        guard let record,
              let value = String(data: record, encoding: .utf8) else {
            return nil
        }
        let fields = value.split(separator: ":", omittingEmptySubsequences: false)
            .map(String.init)
        guard fields.count == 4,
              fields[0] == version,
              fields[1] == kind,
              fields[3] == keyBinding else {
            return nil
        }
        let slots = fields[2].split(separator: ",", omittingEmptySubsequences: false)
            .map(String.init)
        guard slots.count == 3,
              let unsent = slot(slots[0]),
              let sent = slot(slots[1]) else {
            return nil
        }
        var secrets = AuthKeyCodeSecrets()
        if case let .present(secret) = unsent {
            secrets.unsent = secret
        }
        switch (sent, slots[2]) {
        case (.absent, ""):
            break
        case let (.present(secret), requestId) where DaaRegisteredAuthKey.isCanonicalUUID(requestId):
            secrets.sent = AuthKeyCodeSecrets.Sent(secret: secret, requestId: requestId)
        default:
            return nil
        }
        return secrets.isEmpty ? nil : secrets
    }

    private enum Slot {
        case absent
        case present(Data)
    }

    /// An empty slot, a 32-byte secret, or `nil` for anything else.
    private static func slot(_ field: String) -> Slot? {
        if field.isEmpty {
            return .absent
        }
        guard let secret = Data(base64Encoded: field), secret.count == byteCount else {
            return nil
        }
        return .present(secret)
    }
}

/// The code secret Keychain item as read: its value and the revision every
/// write stores with it.
struct CodeSecretItem: Equatable, Sendable {
    let value: Data
    /// `nil` only for an item this SDK did not write.
    let revision: Data?
}

/// The Keychain operations the code secret record needs. Each is one
/// Keychain call. A write after a read names the revision it read, so if
/// another process changed the item in between, the write fails instead of
/// overwriting that change.
protocol CodeSecretItemStore {
    func read() throws -> CodeSecretItem?
    /// - Returns: `false` when an item already exists.
    func add(_ value: Data, revision: Data) throws -> Bool
    /// Replace the item while it still has revision `expected`.
    /// - Returns: `false` when the item is gone or has another revision.
    func replace(revision expected: Data, with value: Data, revision: Data) throws -> Bool
    /// Delete the item while it still has revision `expected`.
    /// - Returns: `false` when the item is gone or has another revision.
    func delete(revision expected: Data) throws -> Bool
    /// Give the item `revision`, whatever revision it has, leaving its value
    /// as it is.
    /// - Returns: `false` when there is no item.
    func setRevision(_ revision: Data) throws -> Bool
}

/// Read-modify-write of the code secret record that is safe against another
/// process (an app extension sharing the access group) changing it
/// concurrently: a write that finds the item changed reads it again and
/// applies the change to what is there now.
enum AuthKeyCodeSecretStore {
    /// Attempts before giving up on an item that keeps changing underneath.
    static let maximumAttempts = 3

    /// Apply `change` to the secrets stored for the current key, and write
    /// the result if it differs.
    ///
    /// `keyBinding` returns the binding of the key under the tag, or throws
    /// when it is not the caller's key. It runs after every read of the
    /// record. A key is only ever replaced by a newer one, so if the key is
    /// still the caller's after the read, a record that names another key
    /// belongs to an older key (left behind, or written late by a process
    /// that still held it), never to a replacement, and is safe to replace.
    ///
    /// - Throws: `operationCancelled` when the item changed under every
    ///   attempt; whatever `keyBinding`, `change` or the store throws.
    static func update<Output>(
        _ store: some CodeSecretItemStore,
        keyBinding currentKeyBinding: () throws -> String,
        _ change: (inout AuthKeyCodeSecrets) throws -> Output
    ) throws -> Output {
        for _ in 0..<maximumAttempts {
            let item = try store.read()
            let keyBinding = try currentKeyBinding()
            let current = AuthKeyCodeSecretCodec.decode(item?.value, keyBinding: keyBinding)
                ?? AuthKeyCodeSecrets()
            var next = current
            let output = try change(&next)
            if next == current {
                return output
            }
            let value = AuthKeyCodeSecretCodec.encode(next, keyBinding: keyBinding)
            let wrote: Bool
            if let item, let revision = item.revision {
                wrote = next.isEmpty
                    ? try store.delete(revision: revision)
                    : try store.replace(revision: revision, with: value, revision: try newRevision())
            } else if item != nil {
                // An item without a revision was not written by this SDK, and
                // a write cannot be made conditional on it. Give it one first,
                // leaving its value as it is, and apply the change on the
                // next attempt with a conditional write. Another process
                // doing the same only changes the revision again, never the
                // value, so neither overwrites the other's secret.
                _ = try store.setRevision(try newRevision())
                wrote = false
            } else {
                wrote = try store.add(value, revision: try newRevision())
            }
            if wrote {
                return output
            }
        }
        throw DaaSecureKeyError.operationCancelled
    }

    private static func newRevision() throws -> Data {
        try DaaSecureRandom.bytes(count: 16)
    }
}

// The Keychain side of the code secret record.
extension SecureEnclaveAuthKeyBackend {
    static let codeSecretService = "com.circle.daa.authkey.code-secret.v1"

    func updateCodeSecrets<Output: Sendable>(
        descriptor: AuthKeyDescriptor,
        expectedKeyBinding: String?,
        _ change: @escaping @Sendable (inout AuthKeyCodeSecrets) throws -> Output
    ) async throws -> Output {
        try descriptor.requireExplicitAccessGroup(required: requiresExplicitAccessGroup)
        // `currentKeyBinding` loads the key and applies the same rule, but
        // only after the record is read. Refuse before touching the record.
        try requireSupportedRuntime(for: descriptor)
        return try await Self.metadataExecutor.run { [self] in
            try AuthKeyCodeSecretStore.update(
                KeychainCodeSecretItemStore(
                    query: Self.genericPasswordQuery(
                        descriptor: descriptor,
                        service: Self.codeSecretService
                    )
                ),
                keyBinding: {
                    // Reading the public key needs no user authentication.
                    guard let keyBinding = try currentKeyBinding(descriptor: descriptor) else {
                        throw DaaSecureKeyError.keyNotFound
                    }
                    // Never read or store a secret for a key that replaced
                    // the one the caller resolved.
                    if let expectedKeyBinding {
                        try Self.requireKeyBinding(keyBinding, matches: expectedKeyBinding)
                    }
                    return keyBinding
                },
                change
            )
        }
    }

    /// Delete the record whatever it holds, for a key that is being deleted
    /// or was just minted.
    func deleteCodeSecretRecord(descriptor: AuthKeyDescriptor) throws {
        let query = Self.genericPasswordQuery(
            descriptor: descriptor,
            service: Self.codeSecretService
        )
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Self.map(status: status, fallback: .keyAccessFailed)
        }
    }
}

/// `CodeSecretItemStore` over one generic-password item. The revision is
/// kept in `kSecAttrGeneric`, which a query can match, so a replace or delete
/// that names it is a compare-and-swap done by the Keychain itself.
struct KeychainCodeSecretItemStore: CodeSecretItemStore {
    let query: [String: Any]

    func read() throws -> CodeSecretItem? {
        var search = query
        search[kSecReturnData as String] = true
        search[kSecReturnAttributes as String] = true
        search[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw SecureEnclaveAuthKeyBackend.metadataReadFailure(status: status, mode: .resolving)
        }
        // The access group scopes the query to one item on iOS; never let
        // Keychain Services pick one of several.
        guard let items = result as? [[String: Any]], items.count == 1,
              let value = items[0][kSecValueData as String] as? Data else {
            throw DaaSecureKeyError.keyMetadataUnavailable
        }
        return CodeSecretItem(value: value, revision: items[0][kSecAttrGeneric as String] as? Data)
    }

    func add(_ value: Data, revision: Data) throws -> Bool {
        var attributes = query
        attributes.merge(Self.attributes(value: value, revision: revision)) { _, new in new }
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem {
            return false
        }
        try Self.require(status)
        return true
    }

    func replace(revision expected: Data, with value: Data, revision: Data) throws -> Bool {
        try Self.found(SecItemUpdate(
            matching(expected) as CFDictionary,
            Self.attributes(value: value, revision: revision) as CFDictionary
        ))
    }

    func delete(revision expected: Data) throws -> Bool {
        try Self.found(SecItemDelete(matching(expected) as CFDictionary))
    }

    func setRevision(_ revision: Data) throws -> Bool {
        try Self.found(SecItemUpdate(
            query as CFDictionary,
            [kSecAttrGeneric as String: revision] as CFDictionary
        ))
    }

    /// The item only while it still has revision `expected`.
    private func matching(_ expected: Data) -> [String: Any] {
        var match = query
        match[kSecAttrGeneric as String] = expected
        return match
    }

    /// `false` when no item matched.
    private static func found(_ status: OSStatus) throws -> Bool {
        if status == errSecItemNotFound {
            return false
        }
        try require(status)
        return true
    }

    private static func attributes(value: Data, revision: Data) -> [String: Any] {
        [
            // No access control: reading the secret to show the matching
            // code must never prompt for Face ID / Touch ID.
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            kSecAttrGeneric as String: revision,
            kSecValueData as String: value
        ]
    }

    private static func require(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw SecureEnclaveAuthKeyBackend.map(status: status, fallback: .keyAccessFailed)
        }
    }
}
