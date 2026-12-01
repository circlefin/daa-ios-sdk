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

/// Covers the add-a-device code secret kept beside the AuthKey. A new
/// `DaaSecureKey` over the same fake backend stands in for an app restart:
/// the backend models the Keychain, which outlives the process.
final class DaaSecureKeyCodeSecretTests: XCTestCase {
    func testSameSecretComesBackFromANewHandle() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let secret = try await key.codeSecret()
        XCTAssertEqual(secret.count, 32)
        let again = try await key.codeSecret()
        XCTAssertEqual(again, secret)

        let restarted = try Self.key(backend: backend)
        _ = try await restarted.resolveOrCreate()
        let restored = try await restarted.codeSecret()
        XCTAssertEqual(restored, secret)
    }

    func testDeleteCodeSecretDeletesOnlyAMatchingSecret() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let secret = try await key.codeSecret()

        // A late answer to an earlier registration names an older secret.
        try await key.deleteCodeSecret(Data(repeating: 0x07, count: 32))
        let kept = try await key.codeSecret()
        XCTAssertEqual(kept, secret)

        try await key.deleteCodeSecret(secret)
        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
        let next = try await key.codeSecret()
        XCTAssertNotEqual(next, secret)
    }

    func testDeleteCodeSecretSucceedsWithoutResolutionOrSecret() async throws {
        let backend = FakeAuthKeyBackend()
        try await Self.key(backend: backend).deleteCodeSecret(Data(repeating: 1, count: 32))

        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let secret = try await key.codeSecret()
        // A restarted handle that has not resolved the key can still delete.
        try await Self.key(backend: backend).deleteCodeSecret(secret)
        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
    }

    func testForgetLocalKeyDeletesTheSecret() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let secret = try await key.codeSecret()

        try await key.forgetLocalKey()
        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
        _ = try await key.resolveOrCreate()
        let next = try await key.codeSecret()
        XCTAssertNotEqual(next, secret)
    }

    func testANewKeyNeverReusesTheOldKeysSecret() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let secret = try await key.codeSecret()

        // Another handle or process deletes the key and mints a new one.
        await backend.replaceKey()
        await assertThrows(.keyNotFound) {
            _ = try await key.codeSecret()
        }
        let replacement = try Self.key(backend: backend)
        _ = try await replacement.resolveOrCreate()
        let next = try await replacement.codeSecret()
        XCTAssertNotEqual(next, secret)
    }

    func testCorruptOrForeignRecordIsReplaced() async throws {
        let planted = Data(repeating: 0x05, count: 32)
        let foreign = AuthKeyCodeSecretCodec.encode(
            AuthKeyCodeSecrets(unsent: planted),
            keyBinding: "another-key"
        )
        let corrupt = [
            Data("not a record".utf8),
            Data([0xff, 0xfe]),
            Data("v2:codeSecret:\(planted.base64EncodedString()),,:x".utf8)
        ]
        for record in [foreign] + corrupt {
            let backend = FakeAuthKeyBackend()
            let key = try Self.key(backend: backend)
            _ = try await key.resolveOrCreate()
            await backend.plantCodeSecretRecord(record, for: try Self.descriptor())

            let secret = try await key.codeSecret()
            XCTAssertEqual(secret.count, 32)
            XCTAssertNotEqual(secret, planted)
            let sent = try await key.sentCodeSecret(requestId: Self.requestID)
            XCTAssertNil(sent)
            let stored = await backend.codeSecretRecord(for: try Self.descriptor())
            XCTAssertEqual(
                AuthKeyCodeSecretCodec.decode(stored, keyBinding: FakeAuthKeyBackend.keyBinding(mint: 1)),
                AuthKeyCodeSecrets(unsent: secret)
            )
        }
    }

    func testSentSecretSurvivesARestartAndIsNeverSealedAgain() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let first = try await key.codeSecret()

        let marked = try await key.markCodeSecretSent(first, requestId: Self.requestID)
        XCTAssertTrue(marked)
        let next = try await key.codeSecret()
        XCTAssertNotEqual(next, first)

        let restarted = try Self.key(backend: backend)
        _ = try await restarted.resolveOrCreate()
        let sent = try await restarted.sentCodeSecret(requestId: Self.requestID)
        XCTAssertEqual(sent, first)
        let otherRequest = try await restarted.sentCodeSecret(requestId: Self.otherRequestID)
        XCTAssertNil(otherRequest)
        let unsent = try await restarted.codeSecret()
        XCTAssertEqual(unsent, next)

        // A retry for the same request changes nothing.
        let retried = try await restarted.markCodeSecretSent(first, requestId: Self.requestID)
        XCTAssertTrue(retried)
        let afterRetry = try await restarted.codeSecret()
        XCTAssertEqual(afterRetry, next)
    }

    func testOnlyTheUnsentSecretCanBeMarkedSent() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let first = try await key.codeSecret()
        _ = try await key.markCodeSecretSent(first, requestId: Self.requestID)
        let next = try await key.codeSecret()

        // Already sent for another request, or never kept: never sent again.
        let resent = try await key.markCodeSecretSent(first, requestId: Self.otherRequestID)
        XCTAssertFalse(resent)
        let unknown = try await key.markCodeSecretSent(
            Data(repeating: 9, count: 32),
            requestId: Self.otherRequestID
        )
        XCTAssertFalse(unknown)
        let unsent = try await key.codeSecret()
        XCTAssertEqual(unsent, next)
        let sent = try await key.sentCodeSecret(requestId: Self.requestID)
        XCTAssertEqual(sent, first)

        await assertThrows(.invalidSigningInput) {
            _ = try await key.markCodeSecretSent(next, requestId: "not-a-uuid")
        }
    }

    func testARequestKeepsTheFirstSecretSentForIt() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let first = try await key.codeSecret()
        _ = try await key.markCodeSecretSent(first, requestId: Self.requestID)
        let next = try await key.codeSecret()

        // Circle hands the same request back: its seal commits to `first`.
        let replaced = try await key.markCodeSecretSent(next, requestId: Self.requestID)
        XCTAssertFalse(replaced)
        let sent = try await key.sentCodeSecret(requestId: Self.requestID)
        XCTAssertEqual(sent, first)
        let unsent = try await key.codeSecret()
        XCTAssertEqual(unsent, next)
    }

    func testDeleteCodeSecretRemovesTheSentSecretToo() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let first = try await key.codeSecret()
        _ = try await key.markCodeSecretSent(first, requestId: Self.requestID)
        let next = try await key.codeSecret()

        try await key.deleteCodeSecret(first)
        let sent = try await key.sentCodeSecret(requestId: Self.requestID)
        XCTAssertNil(sent)
        let unsent = try await key.codeSecret()
        XCTAssertEqual(unsent, next)

        try await key.deleteCodeSecret(next)
        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
    }

    func testCodeSecretRequiresAResolvedKey() async throws {
        let backend = FakeAuthKeyBackend()
        _ = try await Self.key(backend: backend).resolveOrCreate()
        // It never mints a key and never answers for one it has not resolved.
        await assertThrows(.resolutionRequired) {
            _ = try await Self.key(backend: backend).codeSecret()
        }
        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
    }

    func testForgetDuringCodeSecretLeavesNoSecretBehind() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()

        // The read has stored its secret when the forget runs.
        await backend.hold(.codeSecret)
        let read = Task { try await key.codeSecret() }
        await backend.waitUntilHeld(.codeSecret)
        try await key.forgetLocalKey()
        await backend.release(.codeSecret)
        _ = try? await read.value

        let stored = await backend.codeSecretRecord(for: try Self.descriptor())
        XCTAssertNil(stored)
        await assertThrows(.resolutionRequired) {
            _ = try await key.codeSecret()
        }
    }

    private func assertThrows(
        _ expected: DaaSecureKeyError,
        operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("Expected \(expected)")
        } catch {
            XCTAssertEqual(error as? DaaSecureKeyError, expected)
        }
    }

    private static func identity() throws -> DaaAuthKeyIdentity {
        try DaaAuthKeyIdentity(
            appID: "code-secret",
            environment: .sandbox,
            installationID: installationID
        )
    }

    private static func descriptor() throws -> AuthKeyDescriptor {
        try identity().descriptor()
    }

    private static func key(backend: FakeAuthKeyBackend) throws -> DaaSecureKey {
        DaaSecureKey(identity: try identity(), backend: backend)
    }

    private static let requestID = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"
    private static let otherRequestID = "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"

    private static let installationID: UUID = {
        guard let value = UUID(uuidString: "0d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6") else {
            preconditionFailure("Static installation UUID must be valid")
        }
        return value
    }()
}
