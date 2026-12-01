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
import XCTest

@testable import DaaSdk

/// The code secret record's codec and its conditional read-modify-write. An
/// `InMemoryCodeSecretItemStore` hook runs a second update between the first
/// one's read and write, as an app extension sharing the key can.
final class AuthKeyCodeSecretStoreTests: XCTestCase {
    private static let binding = "binding"
    private static let requestID = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"

    func testConcurrentFirstStoresReturnTheSameSecret() throws {
        let store = InMemoryCodeSecretItemStore()
        var other: Data?
        store.beforeNextWrite = { other = try Self.unsentSecret(store) }

        let secret = try Self.unsentSecret(store)

        XCTAssertEqual(secret, other)
        XCTAssertEqual(Self.stored(store), AuthKeyCodeSecrets(unsent: secret))
    }

    func testConcurrentRepairsOfAForeignRecordReturnTheSameSecret() throws {
        let foreign = AuthKeyCodeSecretCodec.encode(
            AuthKeyCodeSecrets(unsent: Data(repeating: 5, count: 32)),
            keyBinding: "old-key"
        )
        // With a revision, and without one (an item this SDK did not write).
        for revision in [Data(repeating: 1, count: 16), nil] {
            let store = InMemoryCodeSecretItemStore()
            store.item = CodeSecretItem(value: foreign, revision: revision)
            var other: Data?
            store.beforeNextWrite = { other = try Self.unsentSecret(store) }

            let secret = try Self.unsentSecret(store)

            XCTAssertNotNil(other)
            XCTAssertEqual(secret, other)
            XCTAssertEqual(Self.stored(store), AuthKeyCodeSecrets(unsent: secret))
        }
    }

    func testARepairRacingTheFirstRevisionOfAnItemStillConverges() throws {
        let store = InMemoryCodeSecretItemStore()
        store.item = CodeSecretItem(value: Data("x".utf8), revision: nil)
        var other: Data?
        // This call gives the item a revision; before its replace, another
        // process repairs the item.
        store.beforeNextWrite = {
            store.beforeNextWrite = { other = try Self.unsentSecret(store) }
        }

        let secret = try Self.unsentSecret(store)

        XCTAssertNotNil(other)
        XCTAssertEqual(secret, other)
        XCTAssertEqual(Self.stored(store), AuthKeyCodeSecrets(unsent: secret))
    }

    func testDeleteNeverRemovesASecretStoredAfterItsRead() throws {
        let store = InMemoryCodeSecretItemStore()
        let old = try Self.unsentSecret(store)
        var newer: Data?
        // Another process deletes the same secret and stores a new one
        // between this delete's read and its write.
        store.beforeNextWrite = {
            try Self.remove(old, from: store)
            newer = try Self.unsentSecret(store)
        }

        try Self.remove(old, from: store)

        XCTAssertNotNil(newer)
        XCTAssertNotEqual(newer, old)
        XCTAssertEqual(Self.stored(store), AuthKeyCodeSecrets(unsent: newer))
    }

    func testAKeyReplacedBeforeTheReadKeepsItsReplacementsSecret() throws {
        let store = InMemoryCodeSecretItemStore()
        var keyUnderTag = Self.binding
        var replacementSecret: Data?
        // After this call starts, another process replaces the key and stores
        // the new key's secret before this call reads the record.
        store.beforeNextRead = {
            keyUnderTag = "replacement-key"
            store.item = nil
            replacementSecret = try AuthKeyCodeSecretStore.update(
                store,
                keyBinding: { "replacement-key" },
                { try $0.unsentSecret() }
            )
        }

        XCTAssertThrowsError(
            try AuthKeyCodeSecretStore.update(
                store,
                keyBinding: {
                    try SecureEnclaveAuthKeyBackend.requireKeyBinding(keyUnderTag, matches: Self.binding)
                    return keyUnderTag
                },
                { try $0.unsentSecret() }
            )
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .keyNotFound)
        }
        XCTAssertNotNil(replacementSecret)
        XCTAssertEqual(
            AuthKeyCodeSecretCodec.decode(store.item?.value, keyBinding: "replacement-key"),
            AuthKeyCodeSecrets(unsent: replacementSecret)
        )
    }

    func testMarkSentAppliesToTheRecordAsItIsNow() throws {
        let store = InMemoryCodeSecretItemStore()
        let secret = try Self.unsentSecret(store)
        // Another process sends the same secret first.
        store.beforeNextWrite = {
            XCTAssertTrue(try Self.markSent(secret, in: store))
        }

        XCTAssertTrue(try Self.markSent(secret, in: store))

        let stored = try XCTUnwrap(Self.stored(store))
        XCTAssertEqual(stored.sent, AuthKeyCodeSecrets.Sent(secret: secret, requestId: Self.requestID))
        // One new unsent secret, not one per process.
        XCTAssertNotNil(stored.unsent)
        XCTAssertNotEqual(stored.unsent, secret)
    }

    func testARecordThatKeepsChangingFailsInsteadOfOverwriting() throws {
        let store = InMemoryCodeSecretItemStore()
        _ = try Self.unsentSecret(store)
        func changeAgain() {
            store.beforeNextWrite = {
                let item = try XCTUnwrap(store.item)
                store.item = CodeSecretItem(value: item.value, revision: Data(UUID().uuidString.utf8))
                changeAgain()
            }
        }
        changeAgain()
        let before = store.item?.value

        XCTAssertThrowsError(
            try Self.update(store) { $0.unsent = nil }
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .operationCancelled)
        }
        XCTAssertEqual(store.item?.value, before)
        XCTAssertEqual(store.writeCount, 1 + AuthKeyCodeSecretStore.maximumAttempts)
    }

    func testReadsWriteNothing() throws {
        let store = InMemoryCodeSecretItemStore()
        let secret = try Self.unsentSecret(store)
        let writes = store.writeCount

        XCTAssertEqual(try Self.unsentSecret(store), secret)
        XCTAssertNil(try Self.update(store) {
            $0.sentSecret(requestId: Self.requestID)
        })
        try Self.remove(Data(repeating: 7, count: 32), from: store)
        XCTAssertEqual(store.writeCount, writes)
    }

    func testCodecRoundTripsAndRejectsUntrustedRecords() {
        let unsent = Data((0..<32).map { UInt8($0) })
        let sent = Data((32..<64).map { UInt8($0) })
        let both = AuthKeyCodeSecrets(
            unsent: unsent,
            sent: AuthKeyCodeSecrets.Sent(secret: sent, requestId: Self.requestID)
        )
        let record = AuthKeyCodeSecretCodec.encode(both, keyBinding: Self.binding)
        XCTAssertEqual(
            String(data: record, encoding: .utf8),
            "v1:codeSecret:\(unsent.base64EncodedString()),\(sent.base64EncodedString()),"
                + "\(Self.requestID):binding"
        )
        XCTAssertEqual(AuthKeyCodeSecretCodec.decode(record, keyBinding: Self.binding), both)
        let sentOnly = AuthKeyCodeSecrets(sent: both.sent)
        XCTAssertEqual(
            AuthKeyCodeSecretCodec.decode(
                AuthKeyCodeSecretCodec.encode(sentOnly, keyBinding: Self.binding),
                keyBinding: Self.binding
            ),
            sentOnly
        )
        XCTAssertNil(AuthKeyCodeSecretCodec.decode(record, keyBinding: "other"))
        XCTAssertNil(AuthKeyCodeSecretCodec.decode(nil, keyBinding: Self.binding))

        let secret = unsent.base64EncodedString()
        let rejected = [
            "",
            "v1:codeSecret:,,:binding",
            "v1:codeSecret:\(secret),,",
            "v1:codeSecret:\(secret),,:",
            "v1:codeSecret:\(secret),:binding",
            "v1:codeSecret:\(secret),,,:binding",
            "v1:codeSecret:\(secret),,:binding:extra",
            "v1:registration:\(secret),,:binding",
            "v3:codeSecret:\(secret),,:binding",
            "v1:codeSecret:\(Data(repeating: 1, count: 31).base64EncodedString()),,:binding",
            "v1:codeSecret:\(Data(repeating: 1, count: 33).base64EncodedString()),,:binding",
            "v1:codeSecret:\(Base64URL.encode(Data(repeating: 0xfb, count: 32))),,:binding",
            "v1:codeSecret:\(secret),\(secret),:binding",
            "v1:codeSecret:\(secret),,\(Self.requestID):binding",
            "v1:codeSecret:\(secret),\(secret),not-a-uuid:binding"
        ]
        for value in rejected {
            XCTAssertNil(
                AuthKeyCodeSecretCodec.decode(Data(value.utf8), keyBinding: Self.binding),
                value
            )
        }
    }

    private static func update<Output>(
        _ store: InMemoryCodeSecretItemStore,
        _ change: (inout AuthKeyCodeSecrets) throws -> Output
    ) throws -> Output {
        try AuthKeyCodeSecretStore.update(store, keyBinding: { binding }, change)
    }

    private static func unsentSecret(_ store: InMemoryCodeSecretItemStore) throws -> Data {
        try update(store) { try $0.unsentSecret() }
    }

    private static func markSent(_ secret: Data, in store: InMemoryCodeSecretItemStore) throws -> Bool {
        try update(store) {
            try $0.markSent(secret, requestId: requestID)
        }
    }

    private static func remove(_ secret: Data, from store: InMemoryCodeSecretItemStore) throws {
        try update(store) { $0.remove(secret) }
    }

    private static func stored(_ store: InMemoryCodeSecretItemStore) -> AuthKeyCodeSecrets? {
        AuthKeyCodeSecretCodec.decode(store.item?.value, keyBinding: binding)
    }
}
