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

@testable import DaaSdk

/// One code secret item in memory, with the Keychain's conditional-write
/// semantics: a replace or delete only applies while the item still has the
/// revision it was read with.
final class InMemoryCodeSecretItemStore: CodeSecretItemStore {
    var item: CodeSecretItem?
    /// Runs once, before the next write, as another process would between
    /// this one's read and write.
    var beforeNextWrite: (() throws -> Void)?
    /// Runs once, before the next read.
    var beforeNextRead: (() throws -> Void)?
    private(set) var writeCount = 0

    func read() throws -> CodeSecretItem? {
        let other = beforeNextRead
        beforeNextRead = nil
        try other?()
        return item
    }

    func add(_ value: Data, revision: Data) throws -> Bool {
        try interleave()
        guard item == nil else {
            return false
        }
        item = CodeSecretItem(value: value, revision: revision)
        return true
    }

    func replace(revision expected: Data, with value: Data, revision: Data) throws -> Bool {
        try interleave()
        guard item != nil, item?.revision == expected else {
            return false
        }
        item = CodeSecretItem(value: value, revision: revision)
        return true
    }

    func delete(revision expected: Data) throws -> Bool {
        try interleave()
        guard item != nil, item?.revision == expected else {
            return false
        }
        item = nil
        return true
    }

    func setRevision(_ revision: Data) throws -> Bool {
        try interleave()
        guard let current = item else {
            return false
        }
        item = CodeSecretItem(value: current.value, revision: revision)
        return true
    }

    private func interleave() throws {
        writeCount += 1
        let other = beforeNextWrite
        beforeNextWrite = nil
        try other?()
    }
}
