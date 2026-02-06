package com.mosfa.privacy.rawrx3dh.interfaces

import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair

interface IdentityKeyManagerInterface {
    suspend fun fetchAndWipeOneTimeSecretKey(pk: String): Key
    suspend fun generateIdentityKeypair(): KeyPair
    suspend fun generatePreKeypair(): KeyPair
    suspend fun getIdentityKeypair(): KeyPair
    suspend fun getMyIdentityString(): String?
    suspend fun getPreKeypair(): KeyPair
    suspend fun persistOneTimeKeys(bundle: List<KeyPair>)
    suspend fun setIdentityKeypair(identitySecret: Key, identityPublic: Key? = null): IdentityKeyManagerInterface
    suspend fun setMyIdentityString(id: String)
}

interface SessionKeyManagerInterface {
    suspend fun getAssocData(id: String): String?
    suspend fun getEncryptionKey(id: String, recipient: Boolean = false): Key
    suspend fun destroySessionKey(id: String)
    suspend fun listSessionIds(): List<String>
    suspend fun setAssocData(id: String, assocData: String)
    suspend fun setSessionKey(id: String, key: Key, recipient: Boolean = false)
}

interface SymmetricEncryptionInterface {
    suspend fun encrypt(
        message: ByteArray,
        key: Key,
        assocData: String? = null
    ): String

    suspend fun decrypt(
        encrypted: String,
        key: Key,
        assocData: String? = null
    ): ByteArray
}
