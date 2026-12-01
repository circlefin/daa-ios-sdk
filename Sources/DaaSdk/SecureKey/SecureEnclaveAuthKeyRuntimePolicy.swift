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

/// Which `DaaEnvironment` may hold an AuthKey on this runtime.
extension SecureEnclaveAuthKeyBackend {
    /// Whether this process runs on the iOS Simulator. Fixed at compile time.
    static let isSimulator: Bool = {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }()

    /// Whether an AuthKey for `environment` may be created or used on this
    /// runtime. A physical device allows every environment. The Simulator
    /// allows only `.sandbox`, because its keys drop `.userPresence` (see
    /// `accessControlFlags(for:)`); a `.production` identity is refused.
    static func isRuntimeSupported(
        environment: DaaEnvironment,
        onSimulator: Bool
    ) -> Bool {
        guard onSimulator else {
            return true
        }
        switch environment {
        case .sandbox:
            return true
        case .production:
            return false
        }
    }

    /// Fails closed with `secureEnclaveUnavailable`, the same error as a
    /// runtime with no Secure Enclave, when `isRuntimeSupported` is false.
    /// Checked before key creation and on every load of an existing key, so a
    /// key left by an earlier build is refused too. The backend passes its own
    /// `onSimulator`, which only tests override, to exercise the Simulator rule
    /// on the macOS host.
    static func requireSupportedRuntime(
        environment: DaaEnvironment,
        onSimulator: Bool
    ) throws {
        guard isRuntimeSupported(environment: environment, onSimulator: onSimulator) else {
            throw DaaSecureKeyError.secureEnclaveUnavailable
        }
    }

    /// `requireSupportedRuntime` for this backend's runtime.
    func requireSupportedRuntime(for descriptor: AuthKeyDescriptor) throws {
        try Self.requireSupportedRuntime(
            environment: descriptor.environment,
            onSimulator: onSimulator
        )
    }
}
