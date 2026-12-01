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

final class SecureEnclaveAuthKeyRuntimePolicyTests: XCTestCase {
    func testSimulatorAllowsOnlySandbox() {
        XCTAssertTrue(
            SecureEnclaveAuthKeyBackend.isRuntimeSupported(
                environment: .sandbox,
                onSimulator: true
            )
        )
        XCTAssertFalse(
            SecureEnclaveAuthKeyBackend.isRuntimeSupported(
                environment: .production,
                onSimulator: true
            )
        )
        XCTAssertNoThrow(
            try SecureEnclaveAuthKeyBackend.requireSupportedRuntime(
                environment: .sandbox,
                onSimulator: true
            )
        )
        XCTAssertThrowsError(
            try SecureEnclaveAuthKeyBackend.requireSupportedRuntime(
                environment: .production,
                onSimulator: true
            )
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .secureEnclaveUnavailable)
        }
    }

    func testPhysicalDeviceAllowsEveryEnvironment() {
        for environment in DaaEnvironment.allCases {
            XCTAssertTrue(
                SecureEnclaveAuthKeyBackend.isRuntimeSupported(
                    environment: environment,
                    onSimulator: false
                )
            )
            XCTAssertNoThrow(
                try SecureEnclaveAuthKeyBackend.requireSupportedRuntime(
                    environment: environment,
                    onSimulator: false
                )
            )
        }
    }

    func testDescriptorCarriesIdentityEnvironment() throws {
        for environment in DaaEnvironment.allCases {
            let identity = try DaaAuthKeyIdentity(
                appID: "com.circle.example",
                environment: environment,
                installationID: UUID(),
                keychainAccessGroup: "TEAMID.com.circle.example",
                defaultAccessGroupOverride: .some("TEAMID.com.circle.example")
            )
            XCTAssertEqual(try identity.descriptor().environment, environment)
        }
    }

    // MARK: - SecureEnclaveAuthKeyBackend wiring

    // A backend built with `onSimulator: true` applies the Simulator rule on
    // the macOS host. Each entry point refuses a `.production` descriptor
    // before any Keychain call, so none of these touches a real Keychain.

    private let production = AuthKeyDescriptor(
        applicationTag: Data("runtime-policy-tests".utf8),
        accessGroup: "TEAMID.com.circle.example",
        environment: .production
    )

    private func simulatorBackend() -> SecureEnclaveAuthKeyBackend {
        SecureEnclaveAuthKeyBackend(requiresExplicitAccessGroup: true, onSimulator: true)
    }

    func testSimulatorBackendResolveOrCreateRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.resolveOrCreate(
                descriptor: self.production,
                protection: .userPresence
            )
        }
    }

    func testSimulatorBackendRegistrationStateRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.registrationState(
                descriptor: self.production,
                protection: .userPresence
            )
        }
    }

    func testSimulatorBackendPublicKeyRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.publicKeyX963(
                descriptor: self.production,
                expectedKeyBinding: "binding"
            )
        }
    }

    func testSimulatorBackendAcknowledgeRegistrationRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            try await backend.acknowledgeRegistration(
                descriptor: self.production,
                protection: .userPresence,
                expectedKeyBinding: "binding"
            )
        }
    }

    func testSimulatorBackendUpsertRegistrationRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            try await backend.upsertRegistration(
                descriptor: self.production,
                protection: .userPresence,
                expectedKeyBinding: "binding",
                registration: DaaRegisteredAuthKey(
                    authKeyId: "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b",
                    ownerBindingId: "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d",
                    registeredAt: Date()
                )
            )
        }
    }

    func testSimulatorBackendRegisteredKeyRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.registeredKey(
                descriptor: self.production,
                protection: .userPresence
            )
        }
    }

    func testSimulatorBackendSignRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.signDER(
                descriptor: self.production,
                expectedKeyBinding: "binding",
                message: Data("message".utf8),
                authenticationPrompt: "prompt"
            )
        }
    }

    func testSimulatorBackendCodeSecretRefusesProduction() async {
        let backend = simulatorBackend()
        await assertSecureEnclaveUnavailable {
            _ = try await backend.updateCodeSecrets(
                descriptor: self.production,
                expectedKeyBinding: nil
            ) { _ in
                XCTFail("The change must not run for a refused identity.")
            }
        }
    }

    func testSimulatorBackendCurrentKeyBindingRefusesProduction() {
        XCTAssertThrowsError(
            try simulatorBackend().currentKeyBinding(descriptor: production)
        ) { error in
            XCTAssertEqual(error as? DaaSecureKeyError, .secureEnclaveUnavailable)
        }
    }

    /// `forgetLocalKey()` is the only way to clear a `.production` key that an
    /// earlier SDK build left on a Simulator, so deletion must stay ungated.
    /// The tag is unique and never created, so the delete finds nothing. The
    /// macOS test host may still refuse the Keychain call itself; only the
    /// runtime refusal fails this test.
    func testSimulatorBackendDeleteIsNotGated() async {
        let descriptor = AuthKeyDescriptor(
            applicationTag: Data("runtime-policy-delete-\(UUID().uuidString)".utf8),
            accessGroup: "TEAMID.com.circle.example",
            environment: .production
        )
        do {
            try await simulatorBackend().deleteKeyAndMetadata(descriptor: descriptor)
        } catch {
            XCTAssertNotEqual(error as? DaaSecureKeyError, .secureEnclaveUnavailable)
        }
    }

    private func assertSecureEnclaveUnavailable(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("A .production identity must be refused on the Simulator.", file: file, line: line)
        } catch {
            XCTAssertEqual(
                error as? DaaSecureKeyError,
                .secureEnclaveUnavailable,
                file: file,
                line: line
            )
        }
    }
}
