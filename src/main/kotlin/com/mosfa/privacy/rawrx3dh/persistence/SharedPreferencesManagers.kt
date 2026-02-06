package com.mosfa.privacy.rawrx3dh.persistence

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair
import com.mosfa.privacy.rawrx3dh.interfaces.IdentityKeyManagerInterface
import com.mosfa.privacy.rawrx3dh.interfaces.SessionKeyManagerInterface

/**
 * Android implementation of IdentityKeyManager using EncryptedSharedPreferences.
 */
class SharedPrefsIdentityKeyManager(
    private val context: Context,
    private val lazySodium: LazySodium
) : IdentityKeyManagerInterface {

    private val sharedPreferences: SharedPreferences by lazy {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        EncryptedSharedPreferences.create(
            context,
            "rawr_identity_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override suspend fun fetchAndWipeOneTimeSecretKey(pk: String): Key {
        val skHex = sharedPreferences.getString("otk_sk_$pk", null)
            ?: throw NoSuchElementException("One-time key not found: $pk")
        val sk = Key.fromHexString(skHex)

        sharedPreferences.edit().remove("otk_sk_$pk").apply()
        return sk
    }

    override suspend fun generateIdentityKeypair(): KeyPair {
        return lazySodium.cryptoSignKeypair()
    }

    override suspend fun generatePreKeypair(): KeyPair {
        return lazySodium.cryptoBoxKeypair()
    }

    override suspend fun getIdentityKeypair(): KeyPair {
        val skHex = sharedPreferences.getString("identity_sk", null)
        val pkHex = sharedPreferences.getString("identity_pk", null)

        return if (skHex != null && pkHex != null) {
            KeyPair(Key.fromHexString(pkHex), Key.fromHexString(skHex))
        } else {
            val kp = generateIdentityKeypair()
            setIdentityKeypair(kp.secretKey, kp.publicKey)
            kp
        }
    }

    override suspend fun getMyIdentityString(): String? {
        return sharedPreferences.getString("my_identity_string", null)
    }

    override suspend fun getPreKeypair(): KeyPair {
        val skHex = sharedPreferences.getString("pre_sk", null)
        val pkHex = sharedPreferences.getString("pre_pk", null)

        return if (skHex != null && pkHex != null) {
            KeyPair(Key.fromHexString(pkHex), Key.fromHexString(skHex))
        } else {
            val kp = generatePreKeypair()
            sharedPreferences.edit()
                .putString("pre_sk", kp.secretKey.asHexString)
                .putString("pre_pk", kp.publicKey.asHexString)
                .apply()
            kp
        }
    }

    override suspend fun persistOneTimeKeys(bundle: List<KeyPair>) {
        val editor = sharedPreferences.edit()
        for (kp in bundle) {
            editor.putString("otk_sk_${kp.publicKey.asHexString}", kp.secretKey.asHexString)
        }
        editor.apply()
    }

    override suspend fun setIdentityKeypair(identitySecret: Key, identityPublic: Key?): IdentityKeyManagerInterface {
        val pk = identityPublic ?: Key.fromBytes(identitySecret.asBytes.sliceArray(32 until 64))
        sharedPreferences.edit()
            .putString("identity_sk", identitySecret.asHexString)
            .putString("identity_pk", pk.asHexString)
            .apply()
        return this
    }

    override suspend fun setMyIdentityString(id: String) {
        sharedPreferences.edit().putString("my_identity_string", id).apply()
    }
}

/**
 * Android implementation of SessionKeyManager using EncryptedSharedPreferences.
 */
class SharedPrefsSessionKeyManager(
    private val context: Context,
    private val lazySodium: LazySodium
) : SessionKeyManagerInterface {

    private val sharedPreferences: SharedPreferences by lazy {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        EncryptedSharedPreferences.create(
            context,
            "rawr_session_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override suspend fun getAssocData(id: String): String? {
        return sharedPreferences.getString("assoc_$id", null)
    }

    override suspend fun getEncryptionKey(id: String, recipient: Boolean): Key {
        val keyType = if (recipient) "receiving" else "sending"
        val keyHex = sharedPreferences.getString("session_${keyType}_$id", null)
            ?: throw NoSuchElementException("Key does not exist for client: $id")

        val currentKey = Key.fromHexString(keyHex)
        val (nextKey, encKey) = symmetricRatchet(currentKey)

        sharedPreferences.edit()
            .putString("session_${keyType}_$id", nextKey.asHexString)
            .apply()

        return encKey
    }

    override suspend fun destroySessionKey(id: String) {
        sharedPreferences.edit()
            .remove("session_sending_$id")
            .remove("session_receiving_$id")
            .remove("assoc_$id")
            .apply()
    }

    override suspend fun listSessionIds(): List<String> {
        return sharedPreferences.all.keys
            .filter { it.startsWith("session_sending_") }
            .map { it.removePrefix("session_sending_") }
    }

    override suspend fun setAssocData(id: String, assocData: String) {
        sharedPreferences.edit().putString("assoc_$id", assocData).apply()
    }

    override suspend fun setSessionKey(id: String, key: Key, recipient: Boolean) {
        val receivingKey: Key
        val sendingKey: Key

        val sendingMsg = "sending".toByteArray()
        val receivingMsg = "receiving".toByteArray()

        if (recipient) {
            receivingKey = Key.fromBytes(lazySodium.cryptoGenericHash(sendingMsg, sendingMsg.size.toLong(), key.asBytes, key.asBytes.size))
            sendingKey = Key.fromBytes(lazySodium.cryptoGenericHash(receivingMsg, receivingMsg.size.toLong(), key.asBytes, key.asBytes.size))
        } else {
            receivingKey = Key.fromBytes(lazySodium.cryptoGenericHash(receivingMsg, receivingMsg.size.toLong(), key.asBytes, key.asBytes.size))
            sendingKey = Key.fromBytes(lazySodium.cryptoGenericHash(sendingMsg, sendingMsg.size.toLong(), key.asBytes, key.asBytes.size))
        }

        sharedPreferences.edit()
            .putString("session_sending_$id", sendingKey.asHexString)
            .putString("session_receiving_$id", receivingKey.asHexString)
            .apply()
    }

    private fun symmetricRatchet(inKey: Key): Pair<Key, Key> {
        val fullHash = ByteArray(64)
        val msg = "Symmetric Ratchet".toByteArray()
        lazySodium.cryptoGenericHash(fullHash, 64, msg, msg.size.toLong(), inKey.asBytes, inKey.asBytes.size)

        val nextKey = Key.fromBytes(fullHash.sliceArray(0 until 32))
        val encKey = Key.fromBytes(fullHash.sliceArray(32 until 64))

        return Pair(nextKey, encKey)
    }
}
