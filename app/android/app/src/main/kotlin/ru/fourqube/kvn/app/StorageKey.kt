package ru.fourqube.kvn.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The core's 32-byte storage key (docs/M2.md, section 5).
 *
 * The key itself is random bytes; on disk it exists only wrapped
 * (AES-256-GCM) by a non-exportable key in the Android Keystore, in the
 * app's no-backup directory. The clear key never leaves this process: it
 * is passed to the core's Open and is not given to Dart, logged or
 * written anywhere.
 */
internal object StorageKey {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val ALIAS = "kvn.storage.wrap"
    private const val FILE = "kvn-storage-key.bin"
    private const val VERSION: Byte = 1
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    class Unavailable(message: String, cause: Throwable? = null) : Exception(message, cause)

    /** Returns the storage key, creating it on first use. */
    @Synchronized
    fun load(context: Context): ByteArray {
        val file = File(context.noBackupFilesDir, FILE)
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        if (file.exists()) {
            val wrapper = ks.getKey(ALIAS, null) as? SecretKey
                ?: throw Unavailable("the Keystore key that protects the app's data is gone")
            return unwrap(wrapper, file.readBytes())
        }
        val wrapper = (ks.getKey(ALIAS, null) as? SecretKey) ?: newWrapper()
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val tmp = File(file.parentFile, "$FILE.tmp")
        tmp.writeBytes(wrap(wrapper, key))
        if (!tmp.renameTo(file)) throw Unavailable("cannot store the wrapped storage key")
        return key
    }

    private fun newWrapper(): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    // Format: version (1) | IV (12) | AES-GCM ciphertext with tag.
    private fun wrap(wrapper: SecretKey, key: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, wrapper) // the Keystore picks a random IV
        c.updateAAD(byteArrayOf(VERSION))
        val iv = c.iv
        require(iv.size == IV_LEN)
        return byteArrayOf(VERSION) + iv + c.doFinal(key)
    }

    private fun unwrap(wrapper: SecretKey, blob: ByteArray): ByteArray {
        if (blob.size < 1 + IV_LEN + 16 || blob[0] != VERSION) throw Unavailable("the wrapped storage key is damaged")
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, wrapper, GCMParameterSpec(TAG_BITS, blob, 1, IV_LEN))
        c.updateAAD(byteArrayOf(VERSION))
        try {
            return c.doFinal(blob, 1 + IV_LEN, blob.size - 1 - IV_LEN)
        } catch (e: Exception) {
            throw Unavailable("the Keystore key does not open the stored storage key", e)
        }
    }
}
