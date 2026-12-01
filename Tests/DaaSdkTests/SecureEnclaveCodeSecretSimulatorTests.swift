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
import XCTest

@testable import DaaSdk

/// The code secret record against the real Keychain, through the public
/// `DaaSecureKey(identity:protection:)`. Every other code secret test uses an
/// in-memory store, so these are the ones that show the Keychain itself
/// refuses a replace or delete naming a stale revision.
///
/// Like `SecureEnclaveSimulatorBackendTests`, they run only in the hosted
/// simulator run (`Scripts/test-ios-simulator.sh`), which sets
/// `DAA_SIM_HOSTED_BACKEND_TESTS=1`, and skip anywhere else.
final class SecureEnclaveCodeSecretSimulatorTests: XCTestCase {
    private static let requestID = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"
    private var createdKeys: [DaaSecureKey] = []

    override func setUpWithError() throws {
        try super.setUpWithError()
        guard ProcessInfo.processInfo.environment["DAA_SIM_HOSTED_BACKEND_TESTS"] == "1" else {
            throw XCTSkip("Runs only in the hosted simulator run: Scripts/test-ios-simulator.sh.")
        }
    }

    override func tearDown() async throws {
        for key in createdKeys {
            try? await key.forgetLocalKey()
        }
        createdKeys.removeAll()
        try await super.tearDown()
    }

    func testSecretsComeBackAfterARelaunchAndForgetDeletesThem() async throws {
        let identity = try makeIdentity()
        let first = makeKey(identity)
        _ = try await first.resolveOrCreate()
        let sent = try await first.codeSecret()
        let marked = try await first.markCodeSecretSent(sent, requestId: Self.requestID)
        XCTAssertTrue(marked)
        let unsent = try await first.codeSecret()

        let relaunched = makeKey(identity)
        _ = try await relaunched.resolveOrCreate()
        let relaunchedUnsent = try await relaunched.codeSecret()
        let relaunchedSent = try await relaunched.sentCodeSecret(requestId: Self.requestID)
        XCTAssertEqual(relaunchedUnsent, unsent)
        XCTAssertEqual(relaunchedSent, sent)

        let store = try Self.store(identity)
        let item = try XCTUnwrap(try store.read())
        XCTAssertEqual(item.revision?.count, 16)

        try await relaunched.forgetLocalKey()
        XCTAssertNil(try store.read())
    }

    func testForeignAndCorruptRecordsAreReplaced() async throws {
        let foreign = AuthKeyCodeSecretCodec.encode(
            AuthKeyCodeSecrets(unsent: Data(repeating: 5, count: 32)),
            keyBinding: "another-key"
        )
        for (record, revision) in [(foreign, Data(repeating: 1, count: 16)), (Data("x".utf8), nil)] {
            let identity = try makeIdentity()
            let key = makeKey(identity)
            _ = try await key.resolveOrCreate()
            try Self.plant(record, revision: revision, identity: identity)

            let secret = try await key.codeSecret()

            XCTAssertNotEqual(secret, Data(repeating: 5, count: 32))
            let again = try await makeKey(identity).codeSecretAfterResolving()
            XCTAssertEqual(again, secret)
        }
    }

    func testTheKeychainRefusesWritesNamingAStaleRevision() async throws {
        let identity = try makeIdentity()
        let key = makeKey(identity)
        _ = try await key.resolveOrCreate()
        _ = try await key.codeSecret()
        let store = try Self.store(identity)
        let stale = try XCTUnwrap(try store.read()?.revision)

        // Another process writes in between.
        XCTAssertTrue(
            try store.replace(revision: stale, with: Data("newer".utf8), revision: Data(repeating: 2, count: 16))
        )

        XCTAssertFalse(
            try store.replace(revision: stale, with: Data("lost".utf8), revision: Data(repeating: 3, count: 16))
        )
        XCTAssertFalse(try store.delete(revision: stale))
        XCTAssertEqual(try store.read()?.value, Data("newer".utf8))
        XCTAssertFalse(try store.add(Data("dup".utf8), revision: Data(repeating: 4, count: 16)))

        // Giving the item a revision keeps its value.
        XCTAssertTrue(try store.setRevision(Data(repeating: 5, count: 16)))
        XCTAssertEqual(
            try store.read(),
            CodeSecretItem(value: Data("newer".utf8), revision: Data(repeating: 5, count: 16))
        )
        XCTAssertFalse(try store.delete(revision: Data(repeating: 2, count: 16)))

        XCTAssertTrue(try store.delete(revision: Data(repeating: 5, count: 16)))
        XCTAssertNil(try store.read())
        XCTAssertFalse(try store.setRevision(Data(repeating: 6, count: 16)))
    }

    private func makeIdentity() throws -> DaaAuthKeyIdentity {
        try DaaAuthKeyIdentity(
            appID: "code-secret-simulator-tests",
            environment: .sandbox,
            installationID: UUID()
        )
    }

    private func makeKey(_ identity: DaaAuthKeyIdentity) -> DaaSecureKey {
        let key = DaaSecureKey(identity: identity)
        createdKeys.append(key)
        return key
    }

    private static func store(_ identity: DaaAuthKeyIdentity) throws -> KeychainCodeSecretItemStore {
        KeychainCodeSecretItemStore(
            query: SecureEnclaveAuthKeyBackend.genericPasswordQuery(
                descriptor: try identity.descriptor(),
                service: SecureEnclaveAuthKeyBackend.codeSecretService
            )
        )
    }

    private static func plant(_ record: Data, revision: Data?, identity: DaaAuthKeyIdentity) throws {
        var attributes = SecureEnclaveAuthKeyBackend.genericPasswordQuery(
            descriptor: try identity.descriptor(),
            service: SecureEnclaveAuthKeyBackend.codeSecretService
        )
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        attributes[kSecValueData as String] = record
        if let revision {
            attributes[kSecAttrGeneric as String] = revision
        }
        XCTAssertEqual(SecItemAdd(attributes as CFDictionary, nil), errSecSuccess)
    }
}

private extension DaaSecureKey {
    func codeSecretAfterResolving() async throws -> Data {
        _ = try await resolveOrCreate()
        return try await codeSecret()
    }
}
