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

import CryptoKit
import Foundation
import XCTest

// Opts in to `.deviceUnlocked` to check it cannot sign an approval.
@testable @_spi(DaaSdkTesting) import DaaSdk

/// `approve_device` binds the typed matching code to the exact approval body
/// and code secret; `deny_device` signs from its bytes alone. Pure checks, so
/// no Secure Enclave or `LAContext` is needed.
final class DeviceApprovalTests: XCTestCase {
    // Known-answer vector. Shared with `daa-android-sdk` and the new device's
    // SDK: all three must derive this seal and code from these inputs.
    private static let thumbprint = Data(repeating: 0x01, count: 32)
    private static let codeNonce = Data(repeating: 0x02, count: 32)
    private static let codeSecret = Data(repeating: 0x03, count: 32)
    private static let codeSeal = "jZT-TzOnRkZ4dk1uj_uELeABX5i9Ceu4KOFwfQbZpZ4"
    private static let code = "032286"
    private static let idempotencyKey = "01234567-89ab-cdef-0123-456789abcdef"

    func testMatchingCodeKnownAnswerVector() {
        XCTAssertEqual(
            Base64URL.encode(
                DeviceApprovalMatchingCode.seal(
                    thumbprint: Self.thumbprint,
                    codeSecret: Self.codeSecret
                )
            ),
            Self.codeSeal
        )
        // Leading zero: the code is zero-padded to six digits.
        XCTAssertEqual(
            DeviceApprovalMatchingCode.code(
                thumbprint: Self.thumbprint,
                codeNonce: Self.codeNonce,
                codeSecret: Self.codeSecret
            ),
            Self.code
        )
    }

    func testBoundApprovalShowsTypedCodeInPromptAndKeepsExactBytes() throws {
        let body = try Self.body()
        let exactBytes = try Self.exactBytes(for: body)

        let input = try DaaDeviceAuthorizationSigningInput(
            exactBytes: exactBytes,
            approvalRequestBody: body,
            codeSecret: Self.codeSecret,
            enteredCode: Self.code
        )

        XCTAssertEqual(input.operation, .approveDevice)
        XCTAssertEqual(input.exactBytes, exactBytes)
        XCTAssertFalse(input.permitsPendingRegistration)
        XCTAssertEqual(input.authenticationPrompt, "Authorizing: device approval (032 286)")
    }

    func testTypedCodeIgnoresSpacesAndDashes() throws {
        let body = try Self.body()
        for entered in ["032 286", "032-286", " 032286 ", "0-3 2-2 8-6"] {
            let input = try DaaDeviceAuthorizationSigningInput(
                exactBytes: try Self.exactBytes(for: body),
                approvalRequestBody: body,
                codeSecret: Self.codeSecret,
                enteredCode: entered
            )
            XCTAssertEqual(
                input.authenticationPrompt,
                "Authorizing: device approval (032 286)",
                "entered \(entered)"
            )
        }
    }

    func testWrongTypedCodeIsMatchingCodeMismatch() throws {
        let body = try Self.body()
        // Only ASCII spaces and dashes are ignored: fullwidth digits, other
        // separators and short codes are not the code.
        for entered in ["032287", "032 287", "32286", "", " - ", "032_286", "\u{FF10}32286"] {
            XCTAssertThrowsError(
                try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try Self.exactBytes(for: body),
                    approvalRequestBody: body,
                    codeSecret: Self.codeSecret,
                    enteredCode: entered
                ),
                "entered \(entered)"
            ) { error in
                XCTAssertEqual(error as? DaaSecureKeyError, .matchingCodeMismatch)
            }
        }
    }

    /// A secret that does not fit the seal is a bad request, not a typo, even
    /// when the typed code is right for the real secret.
    func testCodeSecretThatDoesNotFitSealIsInvalidInput() throws {
        let body = try Self.body()
        for secret in [
            Data(repeating: 0x04, count: 32),
            Data(repeating: 0x03, count: 31),
            Data(repeating: 0x03, count: 33)
        ] {
            assertInvalid(body: body, signedBody: body, codeSecret: secret)
        }
    }

    func testBodyThatDoesNotMatchSignedDigestIsInvalidInput() throws {
        let signedBody = try Self.body()
        let otherBody = try Self.body(["requestId": "aaaaaaaa-0000-4000-8000-000000000000"])
        assertInvalid(body: otherBody, signedBody: signedBody)
    }

    func testMalformedApprovalBodiesAreInvalidInput() throws {
        let otherSeal = Base64URL.encode(
            DeviceApprovalMatchingCode.seal(
                thumbprint: Data(repeating: 0x09, count: 32),
                codeSecret: Self.codeSecret
            )
        )
        let bodies: [[String: Any?]] = [
            ["idempotencyKey": "11111111-1111-4111-8111-111111111111"],
            ["extra": "x"],
            ["codeNonce": nil],
            ["requestId": "not-a-uuid"],
            ["targetAuthKeyId": 7],
            ["targetAuthKeyId": nil, "authKeyId": "3c8e0000-0000-5000-8000-000000000000"],
            ["publicKeyThumbprint": Base64URL.encode(Data(repeating: 0x01, count: 31))],
            ["codeNonce": "not base64url"],
            ["codeSeal": otherSeal],
            ["codeSeal": Base64URL.encode(Data(repeating: 0x05, count: 31))]
        ]
        for overrides in bodies {
            let body = try Self.body(overrides)
            assertInvalid(body: body, signedBody: body, "\(overrides)")
        }
    }

    func testDuplicateMemberInApprovalBodyIsInvalidInput() throws {
        let body = try Self.body()
        let text = try XCTUnwrap(String(data: body, encoding: .utf8))
        let duplicated = Data(
            text.replacingOccurrences(
                of: "{",
                with: "{\"requestId\":\"bbbbbbbb-0000-4000-8000-000000000000\",",
                options: [],
                range: text.range(of: "{")
            ).utf8
        )
        assertInvalid(body: duplicated, signedBody: duplicated)
    }

    func testApproveDeviceNeedsTheApprovalInitializer() throws {
        let exactBytes = try Self.exactBytes(for: try Self.body())
        XCTAssertThrowsError(try DaaDeviceAuthorizationSigningInput(exactBytes: exactBytes)) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
        }
    }

    func testApprovalInitializerRefusesOtherOperations() throws {
        let exactBytes = try DeviceAuthorizationFixture.signingInput(
            payload: DeviceAuthorizationFixture.denyDevicePayload()
        )
        XCTAssertThrowsError(
            try DaaDeviceAuthorizationSigningInput(
                exactBytes: exactBytes,
                approvalRequestBody: try Self.body(),
                codeSecret: Self.codeSecret,
                enteredCode: Self.code
            )
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
        }
    }

    func testDenyDeviceSignsFromExactBytes() throws {
        let exactBytes = try DeviceAuthorizationFixture.signingInput(
            payload: DeviceAuthorizationFixture.denyDevicePayload()
        )
        let input = try DaaDeviceAuthorizationSigningInput(exactBytes: exactBytes)

        XCTAssertEqual(input.operation, .denyDevice)
        XCTAssertEqual(input.exactBytes, exactBytes)
        XCTAssertFalse(input.permitsPendingRegistration)
        XCTAssertEqual(input.authenticationPrompt, "Authorizing: device denial")
    }

    func testApproveAndDenyRejectWrongRouteOrMissingIdempotency() throws {
        let digest = Base64URL.encode(Data(SHA256.hash(data: try Self.body())))
        var payloads: [[String: Any]] = []
        for base in [
            DeviceAuthorizationFixture.approveDevicePayload(bodySHA256: digest),
            DeviceAuthorizationFixture.denyDevicePayload()
        ] {
            var wrongMethod = base
            wrongMethod["method"] = "GET"
            var noIdempotency = base
            noIdempotency.removeValue(forKey: "idempotency_key")
            var swappedPath = base
            swappedPath["canonical_path"] = base["discriminator"] as? String == "deny_device"
                ? "/v1/accounts/auth/deviceApprovals"
                : "/v1/accounts/auth/deviceApprovals/deny"
            payloads += [wrongMethod, noIdempotency, swappedPath]
        }
        for payload in payloads {
            XCTAssertThrowsError(
                try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try DeviceAuthorizationFixture.signingInput(payload: payload),
                    approval: payload["discriminator"] as? String == "approve_device"
                        ? DeviceApproval(
                            requestBody: try Self.body(),
                            codeSecret: Self.codeSecret,
                            enteredCode: Self.code
                        )
                        : nil,
                    nowEpochSeconds: Int64(Date().timeIntervalSince1970)
                ),
                "\(payload)"
            ) { error in
                XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
            }
        }
    }

    // MARK: - Helpers

    static func body(_ overrides: [String: Any?] = [:]) throws -> Data {
        var fields: [String: Any] = [
            "requestId": "c91e0000-0000-4000-8000-000000000000",
            "targetAuthKeyId": "3c8e0000-0000-5000-8000-000000000000",
            "publicKeyThumbprint": Base64URL.encode(thumbprint),
            "codeSeal": codeSeal,
            "codeNonce": Base64URL.encode(codeNonce),
            "idempotencyKey": idempotencyKey
        ]
        for (key, value) in overrides {
            fields[key] = value
        }
        return try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])
    }

    static func exactBytes(for signedBody: Data) throws -> Data {
        try DeviceAuthorizationFixture.signingInput(
            payload: DeviceAuthorizationFixture.approveDevicePayload(
                bodySHA256: Base64URL.encode(Data(SHA256.hash(data: signedBody)))
            )
        )
    }

    private func assertInvalid(
        body: Data,
        signedBody: Data,
        codeSecret: Data = DeviceApprovalTests.codeSecret,
        _ message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try DaaDeviceAuthorizationSigningInput(
                exactBytes: try Self.exactBytes(for: signedBody),
                approvalRequestBody: body,
                codeSecret: codeSecret,
                enteredCode: Self.code
            ),
            message,
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput, message, file: file, line: line)
        }
    }
}

/// The approval prompt reaches the signing backend unchanged, and the
/// test-only `.deviceUnlocked` profile cannot sign an approval.
final class DeviceApprovalSigningTests: XCTestCase {
    func testApprovalPromptReachesBackendAndSignsExactBytes() async throws {
        let fixture = try AuthKeyWireFixture.load()
        let der = try XCTUnwrap(Data(hexadecimal: fixture.signedMessage.derHex))
        let raw = try XCTUnwrap(Data(hexadecimal: fixture.signedMessage.rawHex))
        let backend = FakeAuthKeyBackend(signatureDER: der)
        let key = DaaSecureKey(identity: try Self.identity(), backend: backend)
        _ = try await key.resolveOrCreate()
        try await key.acknowledgeRegistration()
        let input = try Self.approvalInput()

        let signature = try await key.signDeviceAuthorization(signingInput: input)
        let snapshot = await backend.snapshot()

        XCTAssertEqual(signature, raw)
        XCTAssertEqual(snapshot.lastSignedMessage, input.exactBytes)
        XCTAssertEqual(snapshot.lastAuthenticationPrompt, "Authorizing: device approval (032 286)")
    }

    func testDeviceUnlockedRefusesApproval() async throws {
        let backend = FakeAuthKeyBackend()
        let key = DaaSecureKey(
            identity: try Self.identity(),
            protection: .deviceUnlocked,
            backend: backend
        )
        _ = try await key.resolveOrCreate()
        try await key.acknowledgeRegistration()
        let input = try Self.approvalInput()

        do {
            _ = try await key.signDeviceAuthorization(signingInput: input)
            XCTFail("Expected protectionUnavailable")
        } catch {
            XCTAssertEqual(error as? DaaSecureKeyError, .protectionUnavailable)
        }
        let snapshot = await backend.snapshot()
        XCTAssertNil(snapshot.lastSignedMessage)
        XCTAssertNil(snapshot.lastAuthenticationPrompt)
    }

    /// Neither operation is an enrollment step, so a created key that has not
    /// acknowledged its registration signs neither.
    func testUnacknowledgedKeyRefusesApproveAndDeny() async throws {
        let backend = FakeAuthKeyBackend()
        let key = DaaSecureKey(identity: try Self.identity(), backend: backend)
        _ = try await key.resolveOrCreate()
        let deny = try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.denyDevicePayload()
            )
        )

        for input in [try Self.approvalInput(), deny] {
            do {
                _ = try await key.signDeviceAuthorization(signingInput: input)
                XCTFail("Expected authKeyRegistrationRequired for \(input.operation)")
            } catch {
                XCTAssertEqual(error as? DaaSecureKeyError, .authKeyRegistrationRequired)
            }
        }
        let snapshot = await backend.snapshot()
        XCTAssertNil(snapshot.lastSignedMessage)
    }

    private static func approvalInput() throws -> DaaDeviceAuthorizationSigningInput {
        let body = try DeviceApprovalTests.body()
        return try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceApprovalTests.exactBytes(for: body),
            approvalRequestBody: body,
            codeSecret: Data(repeating: 0x03, count: 32),
            enteredCode: "032286"
        )
    }

    private static func identity() throws -> DaaAuthKeyIdentity {
        try DaaAuthKeyIdentity(
            appID: "mobile",
            environment: .sandbox,
            installationID: try XCTUnwrap(UUID(uuidString: "01234567-89ab-cdef-0123-456789abcdef"))
        )
    }
}
