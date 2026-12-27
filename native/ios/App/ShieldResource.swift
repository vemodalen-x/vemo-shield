import CryptoKit
import Foundation

enum ShieldResource {
    enum Failure: Error { case invalid }

    static func open(_ data: Data, key text: String) throws -> Data {
        let magic = Data("VSA1".utf8)
        guard data.count > 32, data.count <= 1048576 + 32, data.starts(with: magic),
              text.utf8.count == 64, text.utf8.allSatisfy({
                  (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
              }) else { throw Failure.invalid }
        var bytes = Data()
        var index = text.startIndex
        for _ in 0..<32 {
            let next = text.index(index, offsetBy: 2)
            guard let byte = UInt8(text[index..<next], radix: 16) else { throw Failure.invalid }
            bytes.append(byte)
            index = next
        }
        let box = try AES.GCM.SealedBox(combined: Data(data.dropFirst(magic.count)))
        return try AES.GCM.open(box, using: SymmetricKey(data: bytes), authenticating: magic)
    }
}
