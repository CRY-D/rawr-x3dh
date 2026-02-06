package com.mosfa.privacy.rawrx3dh.demo

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair
import com.mosfa.privacy.rawrx3dh.X3DH
import com.mosfa.privacy.rawrx3dh.InitClientFunction
import com.mosfa.privacy.rawrx3dh.interfaces.IdentityKeyManagerInterface
import com.mosfa.privacy.rawrx3dh.interfaces.SessionKeyManagerInterface
import com.mosfa.privacy.rawrx3dh.models.InitServerInfo
import com.mosfa.privacy.rawrx3dh.models.SignedPreKey
import com.mosfa.privacy.rawrx3dh.utils.CryptoUtils
import kotlinx.coroutines.runBlocking

/**
 * A simple in-memory implementation of managers for the demo.
 */
class InMemoryIdentityKeyManager(private val lazySodium: com.goterl.lazysodium.LazySodium) : IdentityKeyManagerInterface {
    private var identityKeyPair: KeyPair? = null
    private var myId: String? = null
    private var preKey: KeyPair? = null
    private val otks = mutableMapOf<String, Key>()

    override suspend fun fetchAndWipeOneTimeSecretKey(pk: String): Key {
        return otks.remove(pk) ?: throw NoSuchElementException("OTK not found")
    }

    override suspend fun generateIdentityKeypair(): KeyPair = lazySodium.cryptoSignKeypair()
    override suspend fun generatePreKeypair(): KeyPair = lazySodium.cryptoBoxKeypair()
    override suspend fun getIdentityKeypair(): KeyPair = identityKeyPair ?: generateIdentityKeypair().also { identityKeyPair = it }
    override suspend fun getMyIdentityString(): String? = myId
    override suspend fun getPreKeypair(): KeyPair = preKey ?: generatePreKeypair().also { preKey = it }

    override suspend fun persistOneTimeKeys(bundle: List<KeyPair>) {
        bundle.forEach { otks[it.publicKey.asHexString] = it.secretKey }
    }

    override suspend fun setIdentityKeypair(identitySecret: Key, identityPublic: Key?): IdentityKeyManagerInterface {
        identityKeyPair = KeyPair(identityPublic ?: Key.fromBytes(identitySecret.asBytes.sliceArray(32 until 64)), identitySecret)
        return this
    }

    override suspend fun setMyIdentityString(id: String) {
        myId = id
    }
}

class InMemorySessionKeyManager(private val lazySodium: com.goterl.lazysodium.LazySodium) : SessionKeyManagerInterface {
    private val sessions = mutableMapOf<String, SessionKeys>()
    private val assoc = mutableMapOf<String, String>()

    data class SessionKeys(var sending: Key, var receiving: Key)

    override suspend fun getAssocData(id: String): String? = assoc[id]

    override suspend fun getEncryptionKey(id: String, recipient: Boolean): Key {
        val session = sessions[id] ?: throw NoSuchElementException("No session for $id")
        val currentKey = if (recipient) session.receiving else session.sending

        val fullHash = ByteArray(64)
        val msg = "Symmetric Ratchet".toByteArray()
        lazySodium.cryptoGenericHash(fullHash, 64, msg, msg.size.toLong(), currentKey.asBytes, currentKey.asBytes.size)

        val nextKey = Key.fromBytes(fullHash.sliceArray(0 until 32))
        val encKey = Key.fromBytes(fullHash.sliceArray(32 until 64))

        if (recipient) session.receiving = nextKey else session.sending = nextKey
        return encKey
    }

    override suspend fun destroySessionKey(id: String) {
        sessions.remove(id)
        assoc.remove(id)
    }

    override suspend fun listSessionIds(): List<String> = sessions.keys.toList()
    override suspend fun setAssocData(id: String, assocData: String) { assoc[id] = assocData }

    override suspend fun setSessionKey(id: String, key: Key, recipient: Boolean) {
        val sendingMsg = "sending".toByteArray()
        val receivingMsg = "receiving".toByteArray()
        val sk: Key
        val rk: Key
        if (recipient) {
            rk = Key.fromBytes(lazySodium.cryptoGenericHash(sendingMsg, sendingMsg.size.toLong(), key.asBytes, key.asBytes.size))
            sk = Key.fromBytes(lazySodium.cryptoGenericHash(receivingMsg, receivingMsg.size.toLong(), key.asBytes, key.asBytes.size))
        } else {
            rk = Key.fromBytes(lazySodium.cryptoGenericHash(receivingMsg, receivingMsg.size.toLong(), key.asBytes, key.asBytes.size))
            sk = Key.fromBytes(lazySodium.cryptoGenericHash(sendingMsg, sendingMsg.size.toLong(), key.asBytes, key.asBytes.size))
        }
        sessions[id] = SessionKeys(sk, rk)
    }
}

fun main() = runBlocking {
    val lazySodium = LazySodiumJava(SodiumJava())

    // 1. Setup Alice
    val aliceIdentityManager = InMemoryIdentityKeyManager(lazySodium)
    val aliceSessionManager = InMemorySessionKeyManager(lazySodium)
    val aliceX3DH = X3DH(lazySodium, aliceIdentityManager, aliceSessionManager)
    aliceX3DH.identityKeyManager.setMyIdentityString("Alice")

    // 2. Setup Bob
    val bobIdentityManager = InMemoryIdentityKeyManager(lazySodium)
    val bobSessionManager = InMemorySessionKeyManager(lazySodium)
    val bobX3DH = X3DH(lazySodium, bobIdentityManager, bobSessionManager)
    bobX3DH.identityKeyManager.setMyIdentityString("Bob")

    // Bob publishes his bundle to "server"
    val bobIdentity = bobX3DH.identityKeyManager.getIdentityKeypair()
    val bobPreKey = bobX3DH.identityKeyManager.getPreKeypair()
    val bobOtkBundle = bobX3DH.generateOneTimeKeys(bobIdentity.secretKey, 5)

    // Alice wants to talk to Bob
    val getServerResponse: InitClientFunction = { _: String ->
        // Simulate server response for Bob
        InitServerInfo(
            IdentityKey = bobIdentity.publicKey.asHexString,
            SignedPreKey = SignedPreKey(
                Signature = lazySodium.toHex(CryptoUtils.signBundle(lazySodium, bobIdentity.secretKey, listOf(bobPreKey.publicKey))),
                PreKey = bobPreKey.publicKey.asHexString
            ),
            OneTimeKey = bobOtkBundle.bundle[0]
        )
    }

    println("Alice initiating handshake with Bob...")
    val initialMessage = "Hello Bob! This is Alice.".toByteArray()
    val handshakePacket = aliceX3DH.initSend("Bob", getServerResponse, initialMessage)

    println("Bob receiving Alice's handshake...")
    val (senderId, decryptedMessage) = bobX3DH.initRecv(handshakePacket)
    println("Bob decrypted from $senderId: ${String(decryptedMessage)}")

    // Subsequent messages
    val aliceMsg2 = "How are you doing?".toByteArray()
    val aliceEnc2 = aliceX3DH.encryptNext("Bob", aliceMsg2)
    val bobDec2 = bobX3DH.decryptNext("Alice", aliceEnc2)
    println("Bob decrypted again: ${String(bobDec2)}")

    val bobReply = "I am doing great Alice! Thanks for asking.".toByteArray()
    val bobEncReply = bobX3DH.encryptNext("Alice", bobReply)
    val aliceDecReply = aliceX3DH.decryptNext("Bob", bobEncReply)
    println("Alice decrypted Bob's reply: ${String(aliceDecReply)}")

    println("Handshake and message exchange successful!")
}
