package com.mosfa.privacy.rawrx3dh.utils

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.interfaces.Box
import com.goterl.lazysodium.interfaces.GenericHash
import com.goterl.lazysodium.interfaces.Sign
import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair
import java.nio.ByteBuffer

object CryptoUtils {

    fun concat(vararg args: ByteArray): ByteArray {
        var length = 0
        for (arg in args) {
            length += arg.size
        }
        val output = ByteArray(length)
        var pos = 0
        for (arg in args) {
            System.arraycopy(arg, 0, output, pos, arg.size)
            pos += arg.size
        }
        return output
    }

    fun generateKeyPair(lazySodium: LazySodium): KeyPair {
        return lazySodium.cryptoBoxKeypair()
    }

    fun generateBundle(lazySodium: LazySodium, preKeyCount: Int = 100): List<KeyPair> {
        return List(preKeyCount) { generateKeyPair(lazySodium) }
    }

    fun preHashPublicKeysForSigning(lazySodium: LazySodium, publicKeys: List<Key>): ByteArray {
        val state = GenericHash.State()
        lazySodium.cryptoGenericHashInit(state, null, GenericHash.BYTES)

        val pkLen = ByteBuffer.allocate(4).putInt(publicKeys.size).array()
        lazySodium.cryptoGenericHashUpdate(state, pkLen, pkLen.size.toLong())

        for (pk in publicKeys) {
            val buffer = pk.asBytes
            lazySodium.cryptoGenericHashUpdate(state, buffer, buffer.size.toLong())
        }

        val out = ByteArray(GenericHash.BYTES)
        lazySodium.cryptoGenericHashFinal(state, out, out.size)
        return out
    }

    fun signBundle(lazySodium: LazySodium, signingKey: Key, publicKeys: List<Key>): ByteArray {
        val prehash = preHashPublicKeysForSigning(lazySodium, publicKeys)
        val signature = ByteArray(Sign.BYTES)
        lazySodium.cryptoSignDetached(signature, prehash, prehash.size.toLong(), signingKey.asBytes)
        return signature
    }

    fun verifyBundle(
        lazySodium: LazySodium,
        verificationKey: Key,
        publicKeys: List<Key>,
        signature: ByteArray
    ): Boolean {
        val prehash = preHashPublicKeysForSigning(lazySodium, publicKeys)
        return lazySodium.cryptoSignVerifyDetached(signature, prehash, prehash.size.toLong(), verificationKey.asBytes)
    }

    fun wipe(lazySodium: LazySodium, key: Key) {
        // Fallback to manual zeroing if sodiumMemzero is not found
        val bytes = key.asBytes
        for (i in bytes.indices) {
            bytes[i] = 0
        }
    }
}
