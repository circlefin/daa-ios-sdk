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

// The approving device's side of the add-a-device matching code. The user
// types the code the new device shows; the SDK refuses to sign unless it is
// the code this exact approval body and code secret produce. This keeps an
// honest host from signing without the comparison or with the wrong body or
// secret. It cannot stop a host that holds the code secret from computing the
// code itself, so the host's typed-code screen is part of the trusted path.

/// What an `approve_device` signing input needs beyond its exact bytes.
struct DeviceApproval {
    let requestBody: Data
    let codeSecret: Data
    let enteredCode: String

    /// The prompt for a validated `approve_device` input, after checking that
    /// the body, code secret and typed code all bind to it.
    ///
    /// - Throws: `invalidSigningInput` if the body or secret do not bind to
    ///   `authorization`; `matchingCodeMismatch` if they do but the typed code
    ///   is not the code they produce.
    func authenticationPrompt(
        for authorization: DeviceAuthorizationInputValidator.ValidatedAuthorization
    ) throws -> String {
        guard authorization.operation == .approveDevice,
              codeSecret.count == 32,
              let request = ApprovalRequest(body: requestBody, authorization: authorization),
              DeviceApprovalMatchingCode.seal(
                  thumbprint: request.thumbprint,
                  codeSecret: codeSecret
              ) == request.codeSeal else {
            throw DaaSecureKeyError.invalidSigningInput
        }
        let code = DeviceApprovalMatchingCode.code(
            thumbprint: request.thumbprint,
            codeNonce: request.codeNonce,
            codeSecret: codeSecret
        )
        // The code is shown as "482 913", so spaces and dashes are ignored.
        guard enteredCode.filter({ $0 != " " && $0 != "-" }) == code else {
            throw DaaSecureKeyError.matchingCodeMismatch
        }
        return deviceApprovalAuthorizationPrompt(matchingCode: code)
    }
}

/// The fields of an approval body the matching code reads, accepted only when
/// the body is the one the signing input's `body_sha256` commits to.
private struct ApprovalRequest {
    static let keys: Set<String> = [
        "requestId", "targetAuthKeyId", "publicKeyThumbprint", "codeSeal", "codeNonce",
        "idempotencyKey"
    ]

    let thumbprint: Data
    let codeSeal: Data
    let codeNonce: Data

    init?(
        body: Data,
        authorization: DeviceAuthorizationInputValidator.ValidatedAuthorization
    ) {
        guard Base64URL.encode(Data(SHA256.hash(data: body))) == authorization.bodySHA256,
              !DuplicateJSONKeys.existAtTopLevel(body),
              let request = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
              Set(request.keys) == Self.keys,
              Self.isUUID(request["requestId"]),
              Self.isUUID(request["targetAuthKeyId"]),
              let idempotencyKey = authorization.idempotencyKey,
              request["idempotencyKey"] as? String == idempotencyKey,
              let thumbprint = Self.bytes32(request["publicKeyThumbprint"]),
              let codeSeal = Self.bytes32(request["codeSeal"]),
              let codeNonce = Self.bytes32(request["codeNonce"]) else {
            return nil
        }
        self.thumbprint = thumbprint
        self.codeSeal = codeSeal
        self.codeNonce = codeNonce
    }

    private static func isUUID(_ value: Any?) -> Bool {
        guard let string = value as? String else {
            return false
        }
        return UUID(uuidString: string) != nil
    }

    private static func bytes32(_ value: Any?) -> Data? {
        guard let string = value as? String,
              let bytes = DeviceAuthorizationInputValidator.decodeBase64URL(string),
              bytes.count == 32 else {
            return nil
        }
        return bytes
    }
}

/// The matching-code derivation shared with `daa-android-sdk` and the new
/// device's SDK. Both sides must produce the same six digits from the same
/// inputs; `DeviceApprovalTests` pins a known-answer vector.
enum DeviceApprovalMatchingCode {
    /// `SHA-256("daa-device-code-seal-v1" || thumbprint || codeSecret)`, the
    /// commitment the new device signs into its registration as `codeSeal`.
    static func seal(thumbprint: Data, codeSecret: Data) -> Data {
        Data(SHA256.hash(data: Data("daa-device-code-seal-v1".utf8) + thumbprint + codeSecret))
    }

    /// Six ASCII digits: the first four bytes of
    /// `SHA-256("daa-device-approval-v1" || thumbprint || codeNonce || codeSecret)`
    /// as a big-endian integer, modulo 1,000,000, zero-padded.
    static func code(thumbprint: Data, codeNonce: Data, codeSecret: Data) -> String {
        let digest = SHA256.hash(
            data: Data("daa-device-approval-v1".utf8) + thumbprint + codeNonce + codeSecret
        )
        let value = digest.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } % 1_000_000
        let digits = String(value)
        return String(repeating: "0", count: 6 - digits.count) + digits
    }
}
