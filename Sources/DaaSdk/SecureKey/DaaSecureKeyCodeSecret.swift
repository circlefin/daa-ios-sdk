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

// The add-a-device code secrets.
//
// A new device seals a 32-byte code secret into its registration and shows
// the matching code derived from it. When the same key registers again while
// its request is still waiting, for example after an app restart, Circle
// returns the earlier request with the seal of its first registration, so the
// device must still hold the secret that seal commits to. These secrets are
// therefore kept in the Keychain, beside the key's registration record and
// bound to the key, and survive app restarts.
//
// Two are kept per key. `codeSecret()` is the secret the next registration
// seals; it has never left the device. Once it is sent for approval,
// `markCodeSecretSent(_:requestId:)` keeps it as the sent secret for that
// request and starts a new unsent one, so a later request never seals a
// secret that was already revealed. `sentCodeSecret(requestId:)` returns the
// sent secret if Circle hands back that same request.
//
// None of these calls prompts for Face ID / Touch ID or the passcode. There is
// no expiry on the device clock, which may differ from Circle's: a secret is
// kept until the host deletes it with `deleteCodeSecret(_:)`, until
// `forgetLocalKey()`, or until a new key is minted. (A record another process
// writes for the key while this one forgets it survives, bound to the deleted
// key: it is never read, and the next mint deletes it. See
// docs/secure-key.md.) A stored record that cannot
// be read, or that belongs to another key, reads as no secrets and is
// replaced. Every change is conditional on the record being unchanged since
// it was read, so an app and an extension sharing the key cannot overwrite or
// delete each other's secrets.
//
// The secrets are secret: never log them.
extension DaaSecureKey {
    /// The secret this key's next registration seals: the one kept, or 32 new
    /// random bytes, stored before they are returned.
    ///
    /// - Throws: `resolutionRequired` if this actor has not resolved the key
    ///   with `resolveOrCreate()` or a non-`nil` `resolveExisting()`, including
    ///   after `forgetLocalKey()`; `keyNotFound` when the key under the tag is
    ///   no longer the one this actor resolved; `operationCancelled` when
    ///   another process kept changing the record; Keychain failures such as
    ///   `deviceLocked`; and `DaaSecureRandomError.randomnessUnavailable` if
    ///   no secret could be minted. It never mints a key.
    public func codeSecret() async throws -> Data {
        try await updateResolvedKeyCodeSecrets { try $0.unsentSecret() }
    }

    /// Record that `secret`, the unsent secret, is about to be sent for
    /// approval of `requestId`, and start a new unsent secret. Call it before
    /// the send goes out, so a send whose answer is lost is still recorded.
    ///
    /// - Returns: `true` when `secret` is now recorded as sent for
    ///   `requestId`, including when the same secret already was (a retry);
    ///   `false`, with nothing changed, when `secret` is not the unsent
    ///   secret, or when another secret is already sent for `requestId`. Do
    ///   not send `secret` then: Circle keeps one seal per request, so only
    ///   the secret already sent can match it; get it with
    ///   `sentCodeSecret(requestId:)`.
    /// - Throws: `invalidSigningInput` if `requestId` is not a canonical UUID
    ///   string, before anything is read; otherwise as `codeSecret()`.
    public func markCodeSecretSent(_ secret: Data, requestId: String) async throws -> Bool {
        guard DaaRegisteredAuthKey.isCanonicalUUID(requestId) else {
            throw DaaSecureKeyError.invalidSigningInput
        }
        return try await updateResolvedKeyCodeSecrets {
            try $0.markSent(secret, requestId: requestId)
        }
    }

    /// The secret sent for `requestId`, if that is the request the last sent
    /// secret was sent for; otherwise `nil`. Use it when Circle returns a
    /// waiting request: its seal commits to this secret, not the unsent one.
    /// `requestId` must be the string passed to `markCodeSecretSent`; it is
    /// compared exactly, case included.
    ///
    /// - Throws: As `codeSecret()`.
    public func sentCodeSecret(requestId: String) async throws -> Data? {
        try await updateResolvedKeyCodeSecrets { $0.sentSecret(requestId: requestId) }
    }

    /// Delete `secret` from this key's secrets, whether it is the unsent or
    /// the sent one.
    ///
    /// Call it with the secret a registration sealed once Circle says no
    /// request is waiting for this key: the key is active or
    /// recovery-pending, registration was refused, or the request expired,
    /// was cancelled, or was denied. Comparing the bytes means a late answer
    /// to an earlier registration cannot delete a secret a newer one uses.
    ///
    /// Succeeds when no secret is stored, no key exists, or the stored
    /// secrets differ. It does not need the key to be resolved.
    public func deleteCodeSecret(_ secret: Data) async throws {
        do {
            try await backend.updateCodeSecrets(
                descriptor: try identity.descriptor(),
                expectedKeyBinding: nil
            ) { $0.remove(secret) }
        } catch DaaSecureKeyError.keyNotFound {
            // No key, so no secrets: deleting the key deletes them first.
            return
        } catch is CancellationError {
            throw DaaSecureKeyError.operationCancelled
        }
    }

    private func updateResolvedKeyCodeSecrets<Output: Sendable>(
        _ change: @escaping @Sendable (inout AuthKeyCodeSecrets) throws -> Output
    ) async throws -> Output {
        do {
            // `forgetLocalKey()` clears the resolved key before it deletes
            // anything, and the backend orders this call against that delete,
            // which removes the secrets with the key.
            guard let explicitKeyBinding else {
                throw DaaSecureKeyError.resolutionRequired
            }
            return try await backend.updateCodeSecrets(
                descriptor: try identity.descriptor(),
                expectedKeyBinding: explicitKeyBinding,
                change
            )
        } catch is CancellationError {
            throw DaaSecureKeyError.operationCancelled
        }
    }
}
