import Foundation
import Security

/// The core's 32-byte storage key (docs/M2.md, section 5), kept as a
/// generic password item of this app in the user's keychain. The key is
/// created once with the system's secure random generator and passed only
/// to the core's Open: it is never given to Dart, logged or written to a
/// file.
enum StorageKey {
  private static let service = "ru.fourqube.kvn.app.storage"
  private static let account = "storage-key-v1"

  struct Unavailable: Error {
    let message: String
  }

  /// Returns the key, creating it on first use.
  static func load() throws -> Data {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    switch status {
    case errSecSuccess:
      guard let data = item as? Data, data.count == 32 else {
        throw Unavailable(message: "the keychain item of the storage key is damaged")
      }
      return data
    case errSecItemNotFound:
      return try create()
    default:
      throw Unavailable(message: "keychain error \(status)")
    }
  }

  private static func create() throws -> Data {
    var bytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
      throw Unavailable(message: "no secure random bytes")
    }
    let data = Data(bytes)
    for i in bytes.indices { bytes[i] = 0 }
    let attrs: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecAttrLabel as String: "kvn storage key",
      kSecAttrDescription as String: "Encrypts the private keys of the kvn app",
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecValueData as String: data,
    ]
    let status = SecItemAdd(attrs as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw Unavailable(message: "keychain error \(status)")
    }
    return data
  }
}
