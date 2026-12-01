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

@testable @_spi(DaaSdkTesting) import DaaSdk

/// Covers `forgetLocalKey()` interleaving with an acknowledgement or a
/// resolution on the same actor. The fake backend suspends mid-call so each
/// ordering is deterministic.
final class DaaSecureKeyForgetInterleavingTests: XCTestCase {
    private static let authKeyID = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"
    private static let ownerBindingID = "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"

    func testForgetDuringUpsertNeverAcknowledgesTheDeletedKey() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()

        await backend.hold(.upsertRegistration)
        let acknowledgement = Task {
            try await key.acknowledgeRegistration(
                authKeyId: Self.authKeyID,
                ownerBindingId: Self.ownerBindingID
            )
        }
        await backend.waitUntilHeld(.upsertRegistration)
        try await key.forgetLocalKey()
        await backend.release(.upsertRegistration)

        await assertThrows(.keyNotFound) {
            try await acknowledgement.value
        }
        let restored = try await Self.key(backend: backend).resolveExisting()
        XCTAssertNil(restored)
        let resolution = try await key.resolveOrCreate()
        XCTAssertEqual(resolution, .created)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.mintCount, 2)
    }

    func testResolutionStartedDuringForgetWaitsAndResolvesANewKey() async throws {
        // Before and after the delete itself: either way the resolution waits
        // for the whole forget, so it never resolves the key being deleted.
        for point in [FakeAuthKeyHoldPoint.beforeDeletingKey, .afterDeletingKey] {
            let backend = try Self.signingBackend()
            let key = try Self.key(backend: backend)
            _ = try await key.resolveOrCreate()
            let waits = OrderingWaitCounter()
            await key.setForgetOrderingObserverForTesting { await waits.record() }

            await backend.hold(point)
            let forget = Task { try await key.forgetLocalKey() }
            await backend.waitUntilHeld(point)
            let resolve = Task { try await key.resolveOrCreate() }
            await waits.waitUntil(count: 1)
            await backend.release(point)
            try await forget.value
            let resolution = try await resolve.value

            XCTAssertEqual(resolution, .created, "\(point)")
            _ = try await key.thumbprint()
            let signature = try await key.signDeviceAuthorization(
                signingInput: try Self.loginCompletionInput()
            )
            XCTAssertFalse(signature.isEmpty, "\(point)")
            let snapshot = await backend.snapshot()
            XCTAssertEqual(snapshot.mintCount, 2, "\(point)")
            let keys = await backend.keyCount()
            XCTAssertEqual(keys, 1, "\(point)")
        }
    }

    func testForgetDuringResolveOrCreateDoesNotMarkTheDeletedKeyResolved() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }

        // resolveOrCreate mints a key, then suspends before returning.
        await backend.hold(.resolveOrCreate)
        let resolve = Task { try await key.resolveOrCreate() }
        await backend.waitUntilHeld(.resolveOrCreate)
        // The forget waits for that resolution before it deletes anything.
        let forget = Task { try await key.forgetLocalKey() }
        await waits.waitUntil(count: 1)
        await backend.release(.resolveOrCreate)
        try await forget.value

        await assertThrows(.operationCancelled) {
            _ = try await resolve.value
        }
        await assertThrows(.resolutionRequired) {
            _ = try await key.thumbprint()
        }
        await assertThrows(.resolutionRequired) {
            _ = try await key.signDeviceAuthorization(
                signingInput: try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try DeviceAuthorizationFixture.contextSigningInput()
                )
            )
        }
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)

        let resolution = try await key.resolveOrCreate()
        XCTAssertEqual(resolution, .created)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.resolveCount, 2)
        XCTAssertNil(snapshot.lastSignedMessage)
    }

    func testResolutionThatResumesBeforeTheDeleteTaskRunsIsCancelled() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)

        // resolveOrCreate mints a key, then suspends before returning.
        await backend.hold(.resolveOrCreate)
        let resolve = Task { try await key.resolveOrCreate() }
        await backend.waitUntilHeld(.resolveOrCreate)
        // The resolution finishes after the forget is spawned but before its
        // delete task does anything. Its caller must already see the forget.
        await key.setForgetTaskStartObserverForTesting {
            await backend.release(.resolveOrCreate)
            _ = await resolve.result
        }
        try await key.forgetLocalKey()

        await assertThrows(.operationCancelled) {
            _ = try await resolve.value
        }
        await assertThrows(.resolutionRequired) {
            _ = try await key.thumbprint()
        }
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
    }

    func testResolutionThatReachesTheBackendAfterTheForgetStartedLeavesNoKey() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }

        // A resolution is in flight but has not reached the key yet when the
        // forget starts. Unordered, the delete would run first and the
        // resolution would then mint a new key that outlives the forget.
        await backend.hold(.beforeResolving)
        let resolve = Task { try await key.resolveOrCreate() }
        await backend.waitUntilHeld(.beforeResolving)
        let forget = Task { try await key.forgetLocalKey() }
        await waits.waitUntil(count: 1)
        await backend.release(.beforeResolving)
        try await forget.value

        await assertThrows(.operationCancelled) {
            _ = try await resolve.value
        }
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.mintCount, 1)
    }

    func testForgetWaitsForAResolutionTheActorNoLongerTracks() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        try await key.acknowledgeRegistration(
            authKeyId: Self.authKeyID,
            ownerBindingId: Self.ownerBindingID
        )
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }

        // A resolution is held before it reaches the key.
        await backend.hold(.beforeResolving)
        let resolve = Task { try await key.resolveOrCreate() }
        await backend.waitUntilHeld(.beforeResolving)
        // A restore commits the acknowledgement, which retires the actor's
        // handle on that resolution while its backend call is still running.
        let restored = try await key.resolveExisting()
        XCTAssertNotNil(restored)

        let forget = Task { try await key.forgetLocalKey() }
        await waits.waitUntil(count: 1)
        await backend.release(.beforeResolving)
        try await forget.value

        // The forget waited for that backend call, so nothing it minted or
        // found outlives the forget.
        _ = try? await resolve.value
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.mintCount, 1)
    }

    func testConcurrentForgetsRunOneAfterAnother() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }

        await backend.hold(.beforeDeletingKey)
        let first = Task { try await key.forgetLocalKey() }
        await backend.waitUntilHeld(.beforeDeletingKey)
        let second = Task { try await key.forgetLocalKey() }
        // The second forget is waiting for the first, not deleting alongside it.
        await waits.waitUntil(count: 1)
        let duringFirst = await backend.snapshot()
        XCTAssertEqual(duringFirst.deleteCount, 1)
        await backend.release(.beforeDeletingKey)
        try await first.value
        try await second.value

        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.deleteCount, 2)
        let resolution = try await key.resolveOrCreate()
        XCTAssertEqual(resolution, .created)
    }

    func testRestoreOvertakenByAForgetReturnsNothing() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        try await key.acknowledgeRegistration(
            authKeyId: Self.authKeyID,
            ownerBindingId: Self.ownerBindingID
        )

        // A restore reads the acknowledged key's ids, then suspends.
        await backend.hold(.registeredKey)
        let restore = Task { try await key.resolveExisting() }
        await backend.waitUntilHeld(.registeredKey)
        // The forget deletes the key while the restore is suspended.
        try await key.forgetLocalKey()
        await backend.release(.registeredKey)

        // The forget retired that read, so the deleted key's ids are never
        // returned and the actor is not bound to it.
        let restored = try await restore.value
        XCTAssertNil(restored)
        await assertThrows(.resolutionRequired) {
            _ = try await key.thumbprint()
        }
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
    }

    func testFailedForgetLeavesTheActorUnresolvedAndCanBeRetried() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        await backend.failNextDelete(with: .deviceLocked)

        await assertThrows(.deviceLocked) {
            try await key.forgetLocalKey()
        }

        // The key may still exist, but the actor no longer counts as resolved.
        let keysAfterFailure = await backend.keyCount()
        XCTAssertEqual(keysAfterFailure, 1)
        await assertThrows(.resolutionRequired) {
            _ = try await key.thumbprint()
        }
        // The failed forget no longer blocks resolution, and a retry finishes it.
        let resolution = try await key.resolveOrCreate()
        XCTAssertEqual(resolution, .created)
        try await key.forgetLocalKey()
        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.deleteCount, 2)
        XCTAssertEqual(snapshot.mintCount, 1)
    }

    func testResolutionWaitingOnAFailedForgetResolvesTheKeyThatSurvived() async throws {
        let backend = try Self.signingBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }
        await backend.failNextDelete(with: .deviceLocked)

        await backend.hold(.beforeDeletingKey)
        let forget = Task { try await key.forgetLocalKey() }
        await backend.waitUntilHeld(.beforeDeletingKey)
        let resolve = Task { try await key.resolveOrCreate() }
        await waits.waitUntil(count: 1)
        await backend.release(.beforeDeletingKey)

        await assertThrows(.deviceLocked) {
            try await forget.value
        }
        // The waiter is released rather than left waiting on the failed forget.
        let resolution = try await resolve.value
        XCTAssertEqual(resolution, .created)
        _ = try await key.thumbprint()
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.mintCount, 1)
    }

    func testCancellingTheCallerDoesNotStopTheDelete() async throws {
        let backend = FakeAuthKeyBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()

        await backend.hold(.beforeDeletingKey)
        let forget = Task { try await key.forgetLocalKey() }
        await backend.waitUntilHeld(.beforeDeletingKey)
        // The fake, like the Secure Enclave executor, rejects a cancelled
        // task before deleting, so this fails if cancellation reaches the delete.
        forget.cancel()
        await backend.release(.beforeDeletingKey)
        try await forget.value

        let keys = await backend.keyCount()
        XCTAssertEqual(keys, 0)
        await assertThrows(.resolutionRequired) {
            _ = try await key.thumbprint()
        }
        let resolution = try await key.resolveOrCreate()
        XCTAssertEqual(resolution, .created)
        let snapshot = await backend.snapshot()
        XCTAssertEqual(snapshot.deleteCount, 1)
        XCTAssertEqual(snapshot.mintCount, 2)
    }
}

// MARK: Helpers

// An extension so the class body stays within the lint limit.
extension DaaSecureKeyForgetInterleavingTests {
    private func assertThrows(
        _ expected: DaaSecureKeyError,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("Expected \(expected)", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? DaaSecureKeyError, expected, file: file, line: line)
        }
    }

    private static func signingBackend() throws -> FakeAuthKeyBackend {
        let fixture = try AuthKeyWireFixture.load()
        return FakeAuthKeyBackend(
            publicKeyX963: try XCTUnwrap(Data(hexadecimal: fixture.p256PublicKey.x963Hex)),
            signatureDER: try XCTUnwrap(Data(hexadecimal: fixture.signedMessage.derHex))
        )
    }

    private static func loginCompletionInput() throws -> DaaDeviceAuthorizationSigningInput {
        try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.completeSocialLoginPayload()
            )
        )
    }

    private static func key(backend: FakeAuthKeyBackend) throws -> DaaSecureKey {
        DaaSecureKey(
            identity: try DaaAuthKeyIdentity(
                appID: "mobile",
                environment: .sandbox,
                installationID: installationID
            ),
            backend: backend
        )
    }

    private static let installationID: UUID = {
        guard let value = UUID(uuidString: "01234567-89ab-cdef-0123-456789abcdef") else {
            preconditionFailure("Static installation UUID must be valid")
        }
        return value
    }()
}

// Signing interleaved with a forget. An extension so the class body stays
// within the lint limit; it shares the class's private helpers.
extension DaaSecureKeyForgetInterleavingTests {
    func testSignerReadingAuthorityDuringForgetNeverSignsWithAReplacementKey() async throws {
        let backend = try Self.signingBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()

        // The signer reads the unacknowledged key's state, then suspends.
        await backend.hold(.registrationState)
        let sign = Task {
            try await key.signDeviceAuthorization(
                signingInput: try Self.loginCompletionInput()
            )
        }
        await backend.waitUntilHeld(.registrationState)
        // This actor forgets that key, and another handle mints and
        // acknowledges a replacement before the signer's read resumes.
        try await key.forgetLocalKey()
        let other = try Self.key(backend: backend)
        _ = try await other.resolveOrCreate()
        try await other.acknowledgeRegistration(
            authKeyId: Self.authKeyID,
            ownerBindingId: Self.ownerBindingID
        )
        await backend.release(.registrationState)

        await assertThrows(.operationCancelled) {
            _ = try await sign.value
        }
        let snapshot = await backend.snapshot()
        XCTAssertNil(snapshot.lastSignedMessage)
    }

    func testSigningStartedDuringForgetWaitsAndNeverSignsWithTheDeletedKey() async throws {
        let backend = try Self.signingBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        try await key.acknowledgeRegistration(
            authKeyId: Self.authKeyID,
            ownerBindingId: Self.ownerBindingID
        )
        let waits = OrderingWaitCounter()
        await key.setForgetOrderingObserverForTesting { await waits.record() }

        // The acknowledged key still exists while the forget is held.
        await backend.hold(.beforeDeletingKey)
        let forget = Task { try await key.forgetLocalKey() }
        await backend.waitUntilHeld(.beforeDeletingKey)
        let sign = Task {
            try await key.signDeviceAuthorization(
                signingInput: try Self.loginCompletionInput()
            )
        }
        await waits.waitUntil(count: 1)
        await backend.release(.beforeDeletingKey)
        try await forget.value

        await assertThrows(.resolutionRequired) {
            _ = try await sign.value
        }
        let snapshot = await backend.snapshot()
        XCTAssertNil(snapshot.lastSignedMessage)
    }

    func testRegistrationSignerExportingTheKeyDuringForgetNeverSignsWithAReplacementKey() async throws {
        let fixture = try AuthKeyWireFixture.load()
        let publicKeyX963 = try XCTUnwrap(Data(hexadecimal: fixture.p256PublicKey.x963Hex))
        let backend = try Self.signingBackend()
        let key = try Self.key(backend: backend)
        _ = try await key.resolveOrCreate()
        // The fake gives every key the same public key, so the header names
        // the replacement too; only the key generation can stop the signer.
        let signingInput = try DaaRegistrationAuthorizationSigningInput(
            exactBytes: try RegistrationAuthorizationFixture.signingInput(
                header: RegistrationAuthorizationFixture.header(
                    typ: RegistrationAuthorizationFixture.deviceTyp,
                    jwk: RegistrationAuthorizationFixture.embeddedJWK(x963: publicKeyX963)
                ),
                payload: RegistrationAuthorizationFixture.devicePayload()
            )
        )

        // The signer exports the first key's public key for the header
        // check, then suspends.
        await backend.hold(.publicKeyX963)
        let sign = Task {
            try await key.signRegistrationDeviceAuthorization(signingInput: signingInput)
        }
        await backend.waitUntilHeld(.publicKeyX963)
        // This actor forgets that key and resolves a replacement before the
        // export returns.
        try await key.forgetLocalKey()
        _ = try await key.resolveOrCreate()
        await backend.release(.publicKeyX963)

        await assertThrows(.operationCancelled) {
            _ = try await sign.value
        }
        let snapshot = await backend.snapshot()
        XCTAssertNil(snapshot.lastSignedMessage)
    }
}

/// Counts forget-ordering waits, and lets a test wait for a given count
/// without polling or sleeping.
private actor OrderingWaitCounter {
    private var count = 0
    private var waiters: [(target: Int, continuation: CheckedContinuation<Void, Never>)] = []

    func record() {
        count += 1
        let ready = waiters.filter { $0.target <= count }
        waiters.removeAll { $0.target <= count }
        ready.forEach { $0.continuation.resume() }
    }

    func waitUntil(count target: Int) async {
        guard count < target else {
            return
        }
        await withCheckedContinuation { continuation in
            waiters.append((target: target, continuation: continuation))
        }
    }
}
