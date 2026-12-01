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

final class DaaDeviceAuthorizationAllowListTests: XCTestCase {
    func testAcceptsAllSevenRegistryOperationsWithLiteralPaths() throws {
        let completeSocialLogin = DeviceAuthorizationFixture.completeSocialLoginPayload()
        let getDeviceContext = DeviceAuthorizationFixture.getDeviceContextPayload()
        let createAccount = DeviceAuthorizationFixture.createAccountPayload()
        let transfer = DeviceAuthorizationFixture.transferPayload()
        let withdrawal = DeviceAuthorizationFixture.withdrawalPayload()
        let contractExecution = DeviceAuthorizationFixture.contractExecutionPayload()
        let registerDeviceKey = DeviceAuthorizationFixture.registerDeviceKeyPayload()

        XCTAssertEqual(completeSocialLogin["canonical_path"] as? String, "/v1/accounts/auth/sessions")
        XCTAssertEqual(getDeviceContext["canonical_path"] as? String, "/v1/accounts/auth/context")
        XCTAssertEqual(createAccount["canonical_path"] as? String, "/v1/accounts")
        XCTAssertEqual(transfer["canonical_path"] as? String, "/v1/accounts/transfers")
        XCTAssertEqual(withdrawal["canonical_path"] as? String, "/v1/accounts/withdrawals")
        XCTAssertEqual(
            contractExecution["canonical_path"] as? String,
            "/v1/accounts/contractExecutions"
        )
        XCTAssertEqual(
            registerDeviceKey["canonical_path"] as? String,
            "/v1/accounts/auth/keys"
        )
        XCTAssertEqual(registerDeviceKey["schema_version"] as? Int64, 3)

        for payload in [
            completeSocialLogin, getDeviceContext, createAccount, transfer, withdrawal,
            contractExecution, registerDeviceKey
        ] {
            XCTAssertNoThrow(
                try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try DeviceAuthorizationFixture.signingInput(payload: payload)
                )
            )
        }
    }

    func testRejectsSocialSessionsPathOutsideOperationRegistryAndUnknownDiscriminator() throws {
        var unregisteredPath = DeviceAuthorizationFixture.completeSocialLoginPayload()
        unregisteredPath["canonical_path"] = "/v1/accounts/auth/social/sessions"

        var unknownDiscriminator = DeviceAuthorizationFixture.completeSocialLoginPayload()
        unknownDiscriminator["discriminator"] = "unknown_operation"

        XCTAssertThrowsError(
            try DaaDeviceAuthorizationSigningInput(
                exactBytes: try DeviceAuthorizationFixture.signingInput(payload: unregisteredPath)
            )
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
        }
        XCTAssertThrowsError(
            try DaaDeviceAuthorizationSigningInput(
                exactBytes: try DeviceAuthorizationFixture.signingInput(
                    payload: unknownDiscriminator
                )
            )
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
        }
    }

    func testAcceptsContractExecutionAndPreservesExactBytes() throws {
        let exactBytes = try DeviceAuthorizationFixture.signingInput(
            payload: DeviceAuthorizationFixture.contractExecutionPayload()
        )
        let input = try DaaDeviceAuthorizationSigningInput(exactBytes: exactBytes)

        XCTAssertEqual(input.exactBytes, exactBytes)
        XCTAssertEqual(input.operation, .contractExecution)
    }

    func testRejectsInvalidContractExecutionOperationBinding() throws {
        var missingIdempotency = DeviceAuthorizationFixture.contractExecutionPayload()
        missingIdempotency.removeValue(forKey: "idempotency_key")

        var malformedIdempotency = DeviceAuthorizationFixture.contractExecutionPayload()
        malformedIdempotency["idempotency_key"] = "not-a-uuid"

        var wrongPath = DeviceAuthorizationFixture.contractExecutionPayload()
        wrongPath["canonical_path"] = "/v1/accounts/transfers"

        var wrongPathCase = DeviceAuthorizationFixture.contractExecutionPayload()
        wrongPathCase["canonical_path"] = "/v1/accounts/contractexecutions"

        var wrongMethod = DeviceAuthorizationFixture.contractExecutionPayload()
        wrongMethod["method"] = "GET"

        var wrongDiscriminator = DeviceAuthorizationFixture.contractExecutionPayload()
        wrongDiscriminator["discriminator"] = "transfer"

        for payload in [
            missingIdempotency, malformedIdempotency, wrongPath, wrongPathCase, wrongMethod,
            wrongDiscriminator
        ] {
            XCTAssertThrowsError(
                try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try DeviceAuthorizationFixture.signingInput(payload: payload)
                )
            ) { error in
                XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
            }
        }
    }

    func testAcceptsRegisterDeviceKeyOnKeysAndPreservesExactBytes() throws {
        let exactBytes = try DeviceAuthorizationFixture.signingInput(
            payload: DeviceAuthorizationFixture.registerDeviceKeyPayload()
        )
        let input = try DaaDeviceAuthorizationSigningInput(exactBytes: exactBytes)

        XCTAssertEqual(input.exactBytes, exactBytes)
        XCTAssertEqual(input.operation, .registerDeviceKey)
        XCTAssertEqual(DeviceAuthorizationInputValidator.Operation.registerDeviceKey.schemaVersion, 3)
    }

    /// `register_device_key` is version 3 on `/v1/accounts/auth/keys` only.
    /// The superseded `/v1/accounts/auth/deviceKeyRegistration` route and its
    /// version 1 are refused, as is version 3 on any other operation.
    func testRejectsInvalidRegisterDeviceKeyOperationBinding() throws {
        var legacyPath = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        legacyPath["canonical_path"] = "/v1/accounts/auth/deviceKeyRegistration"

        var legacyPathAndVersion = legacyPath
        legacyPathAndVersion["schema_version"] = 1

        var legacyVersion = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        legacyVersion["schema_version"] = 1

        var nextVersion = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        nextVersion["schema_version"] = 4

        var stringVersion = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        stringVersion["schema_version"] = "3"

        var missingIdempotency = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        missingIdempotency.removeValue(forKey: "idempotency_key")

        var malformedIdempotency = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        malformedIdempotency["idempotency_key"] = "not-a-uuid"

        var malformedBodyDigest = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        malformedBodyDigest["body_sha256"] = Base64URL.encode(Data(repeating: 0, count: 31))

        var wrongPathCase = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        wrongPathCase["canonical_path"] = "/v1/accounts/auth/Keys"

        var wrongMethod = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        wrongMethod["method"] = "PUT"

        var passkeyDiscriminator = DeviceAuthorizationFixture.registerDeviceKeyPayload()
        passkeyDiscriminator["discriminator"] = "register_passkey"

        var otherOperationAtVersionThree = DeviceAuthorizationFixture.transferPayload()
        otherOperationAtVersionThree["schema_version"] = 3

        for payload in [
            legacyPath, legacyPathAndVersion, legacyVersion, nextVersion, stringVersion,
            missingIdempotency, malformedIdempotency, malformedBodyDigest, wrongPathCase,
            wrongMethod, passkeyDiscriminator, otherOperationAtVersionThree
        ] {
            XCTAssertThrowsError(
                try DaaDeviceAuthorizationSigningInput(
                    exactBytes: try DeviceAuthorizationFixture.signingInput(payload: payload)
                )
            ) { error in
                XCTAssertEqual(error as? DaaSecureKeyError, .invalidSigningInput)
            }
        }
    }

    func testEnrollmentOperationsPermitPendingRegistration() throws {
        let complete = try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.completeSocialLoginPayload()
            )
        )
        let registerDeviceKey = try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.registerDeviceKeyPayload()
            )
        )
        let transfer = try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.transferPayload()
            )
        )
        let contractExecution = try DaaDeviceAuthorizationSigningInput(
            exactBytes: try DeviceAuthorizationFixture.signingInput(
                payload: DeviceAuthorizationFixture.contractExecutionPayload()
            )
        )

        XCTAssertTrue(complete.permitsPendingRegistration)
        XCTAssertTrue(registerDeviceKey.permitsPendingRegistration)
        XCTAssertFalse(transfer.permitsPendingRegistration)
        XCTAssertFalse(contractExecution.permitsPendingRegistration)
    }
}
