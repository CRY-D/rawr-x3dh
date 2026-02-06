package com.mosfa.privacy.rawrx3dh.utils

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.interfaces.AEAD
import com.goterl.lazysodium.utils.Key
import com.mosfa.privacy.rawrx3dh.interfaces.SymmetricEncryptionInterface
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

private const val VERSION = "v1"
private val VERSION_BUF = VERSION.toByteArray(Charsets.UTF_8)

private val PREFIX_ENCRYPTION_KEY = byteArrayOf(
    0x53, 0x6f, 0x61, 0x74, 0x6f, 0x6b, 0x01, 0x01
)
private val PREFIX_COMMIT_KEY = byteArrayOf(
    0x53, 0x6f, 0x61, 0x74, 0x6f, 0x6b, 0x01, 0xff.toByte()
)

@Serializable
data class AAD(
    val version: String,
    val nonce: String,
    val extra: String? = null
)

class SymmetricCrypto(private val lazySodium: LazySodium) : SymmetricEncryptionInterface {

    override suspend fun encrypt(message: ByteArray, key: Key, assocData: String?): String {
        val nonce = lazySodium.randomBytesBuf(AEAD.XCHACHA20POLY1305_IETF_NPUBBYTES)
        val aad = AAD(
            version = VERSION,
            nonce = lazySodium.toHex(nonce),
            extra = assocData
        )
        val aadJson = Json.encodeToString(aad)
        val (encKey, commitment) = deriveKeys(key, nonce)

        val encrypted = ByteArray(message.size + AEAD.XCHACHA20POLY1305_IETF_ABYTES)
        lazySodium.cryptoAeadXChaCha20Poly1305IetfEncrypt(
            encrypted,
            null,
            message,
            message.size.toLong(),
            aadJson.toByteArray(Charsets.UTF_8),
            aadJson.toByteArray(Charsets.UTF_8).size.toLong(),
            null,
            nonce,
            encKey.asBytes
        )

        return VERSION +
                lazySodium.toHex(nonce) +
                lazySodium.toHex(commitment) +
                lazySodium.toHex(encrypted)
    }

    override suspend fun decrypt(encrypted: String, key: Key, assocData: String?): ByteArray {
        if (encrypted.length < 114) {
            throw IllegalArgumentException("Ciphertext too short")
        }
        val ver = encrypted.substring(0, 2)
        if (ver != VERSION) {
            throw IllegalArgumentException("Incorrect version: $ver")
        }

        val nonceHex = encrypted.substring(2, 50)
        val nonce = lazySodium.toBin(nonceHex)
        val storedCommitmentHex = encrypted.substring(50, 114)
        val storedCommitment = lazySodium.toBin(storedCommitmentHex)
        val ciphertextHex = encrypted.substring(114)
        val ciphertext = lazySodium.toBin(ciphertextHex)

        val aad = AAD(
            version = ver,
            nonce = nonceHex,
            extra = assocData
        )
        val aadJson = Json.encodeToString(aad)

        val (encKey, commitment) = deriveKeys(key, nonce)

        if (!lazySodium.sodiumMemcmp(storedCommitment, commitment, commitment.size)) {
            throw SecurityException("Incorrect commitment value")
        }

        val decrypted = ByteArray(ciphertext.size - AEAD.XCHACHA20POLY1305_IETF_ABYTES)
        val success = lazySodium.cryptoAeadXChaCha20Poly1305IetfDecrypt(
            decrypted,
            null,
            null,
            ciphertext,
            ciphertext.size.toLong(),
            aadJson.toByteArray(Charsets.UTF_8),
            aadJson.toByteArray(Charsets.UTF_8).size.toLong(),
            nonce,
            encKey.asBytes
        )

        if (!success) {
            throw SecurityException("Decryption failed")
        }

        return decrypted
    }

    private fun deriveKeys(key: Key, nonce: ByteArray): Pair<Key, ByteArray> {
        val encKeyBytes = ByteArray(32)
        val encInput = CryptoUtils.concat(PREFIX_ENCRYPTION_KEY, nonce)
        lazySodium.cryptoGenericHash(encKeyBytes, encKeyBytes.size, encInput, encInput.size.toLong(), key.asBytes, key.asBytes.size)

        val commitment = ByteArray(32)
        val commitInput = CryptoUtils.concat(PREFIX_COMMIT_KEY, nonce)
        lazySodium.cryptoGenericHash(commitment, commitment.size, commitInput, commitInput.size.toLong(), key.asBytes, key.asBytes.size)

        return Pair(Key.fromBytes(encKeyBytes), commitment)
    }
}

suspend fun blakeKdf(
    lazySodium: LazySodium,
    ikm: ByteArray,
    salt: ByteArray? = null,
    info: ByteArray? = null
): ByteArray {
    val finalSalt = salt ?: ByteArray(32) { 0 }
    val finalInfo = info ?: "Soatok Dreamseeker test code".toByteArray(Charsets.UTF_8)

    val prk = ByteArray(32)
    lazySodium.cryptoGenericHash(prk, prk.size, ikm, ikm.size.toLong(), finalSalt, finalSalt.size)

    val output = ByteArray(32)
    val infoWithSuffix = CryptoUtils.concat(finalInfo, byteArrayOf(0x01))
    lazySodium.cryptoGenericHash(output, output.size, infoWithSuffix, infoWithSuffix.size.toLong(), prk, prk.size)

    return output
}
