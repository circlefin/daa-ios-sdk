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

/// The Face ID / Touch ID prompt text for an operation without request-specific
/// context. The caller supplies no prompt text at all: any text a caller could
/// set, however validated, could describe a different operation from the one
/// being signed or imitate this line. The operation is shown as the
/// human-readable `authorizationLabel`, never the raw wire discriminator.
///
/// The text is English only, and the caller never sets it.
func operationAuthorizationPrompt(
    operation: DeviceAuthorizationInputValidator.Operation
) -> String {
    "Authorizing: \(operation.authorizationLabel)"
}

/// The approval prompt, with the six-digit matching code the user already
/// typed shown as `(482 913)`. The format matches `daa-android-sdk`.
func deviceApprovalAuthorizationPrompt(matchingCode: String) -> String {
    let label = operationAuthorizationPrompt(operation: .approveDevice)
    return "\(label) (\(matchingCode.prefix(3)) \(matchingCode.suffix(3)))"
}
