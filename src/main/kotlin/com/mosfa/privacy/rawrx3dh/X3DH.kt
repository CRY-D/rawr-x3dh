package com.mosfa.privacy.rawrx3dh

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair
import com.mosfa.privacy.rawrx3dh.interfaces.IdentityKeyManagerInterface
import com.mosfa.privacy.rawrx3dh.interfaces.SessionKeyManagerInterface
import com.mosfa.privacy.rawrx3dh.interfaces.SymmetricEncryptionInterface
import com.mosfa.privacy.rawrx3dh.models.*
import com.mosfa.privacy.rawrx3dh.utils.CryptoUtils
import com.mosfa.privacy.rawrx3dh.utils.SymmetricCrypto
import com.mosfa.privacy.rawrx3dh.utils.blakeKdf

typealias InitClientFunction = suspend (String) -> InitServerInfo

class X3DH(
    val lazySodium: LazySodium,
    val identityKeyManager: IdentityKeyManagerInterface,
    val sessionKeyManager: SessionKeyManagerInterface,
    val encryptor: SymmetricEncryptionInterface = SymmetricCrypto(lazySodium)
) {

    /**
     * Generates and signs a bundle of one-time keys.
     */
    suspend fun generateOneTimeKeys(
        signingKey: Key,
        numKeys: Int = 100
    ): SignedBundle {
        val bundle = CryptoUtils.generateBundle(lazySodium, numKeys)
        val publicKeys = bundle.map { it.publicKey }
        val signature = CryptoUtils.signBundle(lazySodium, signingKey, publicKeys)
        identityKeyManager.persistOneTimeKeys(bundle)

        val encodedBundle = publicKeys.map { lazySodium.toHex(it.asBytes) }

        return SignedBundle(
            signature = lazySodium.toHex(signature),
            bundle = encodedBundle
        )
    }

    /**
     * Get the shared key when sending an initial message.
     */
    private suspend fun initSenderGetSK(
        res: InitServerInfo,
        senderKey: Key
    ): RecipientInitWithSK {
        val identityKey = Key.fromHexString(res.IdentityKey)
        val signedPreKey = Key.fromHexString(res.SignedPreKey.PreKey)
        val signature = lazySodium.toBin(res.SignedPreKey.Signature)

        // Check signature
        val valid = CryptoUtils.verifyBundle(lazySodium, identityKey, listOf(signedPreKey), signature)
        if (!valid) {
            throw SecurityException("Invalid signature")
        }

        val ephemeral = CryptoUtils.generateKeyPair(lazySodium)
        val ephSecret = ephemeral.secretKey
        val ephPublic = ephemeral.publicKey

        // Turn the Ed25519 keys into X25519 keys for X3DH:
        val senderX = ByteArray(32)
        lazySodium.cryptoSignEd25519SkToCurve25519(senderX, senderKey.asBytes)

        val recipientX = ByteArray(32)
        lazySodium.cryptoSignEd25519PkToCurve25519(recipientX, identityKey.asBytes)

        // DH calculations
        val dh1 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh1, senderX, signedPreKey.asBytes)

        val dh2 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh2, ephSecret.asBytes, recipientX)

        val dh3 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh3, ephSecret.asBytes, signedPreKey.asBytes)

        val sk: Key
        if (res.OneTimeKey != null) {
            val dh4 = ByteArray(32)
            val otpk = Key.fromHexString(res.OneTimeKey)
            lazySodium.cryptoScalarMult(dh4, ephSecret.asBytes, otpk.asBytes)

            sk = Key.fromBytes(blakeKdf(
                lazySodium,
                CryptoUtils.concat(dh1, dh2, dh3, dh4)
            ))
            for (i in dh4.indices) dh4[i] = 0
        } else {
            sk = Key.fromBytes(blakeKdf(
                lazySodium,
                CryptoUtils.concat(dh1, dh2, dh3)
            ))
        }

        // Wipe DH keys
        for (i in dh1.indices) dh1[i] = 0
        for (i in dh2.indices) dh2[i] = 0
        for (i in dh3.indices) dh3[i] = 0
        for (i in senderX.indices) senderX[i] = 0
        CryptoUtils.wipe(lazySodium, ephSecret)

        return RecipientInitWithSK(
            ik = identityKey,
            ek = ephPublic,
            sk = sk,
            otk = res.OneTimeKey
        )
    }

    /**
     * Initialize for sending.
     */
    suspend fun initSend(
        recipientIdentity: String,
        getServerResponse: InitClientFunction,
        message: ByteArray
    ): InitSenderInfo {
        val senderIdentity = identityKeyManager.getMyIdentityString() ?: throw IllegalStateException("My identity string not set")
        val identity = identityKeyManager.getIdentityKeypair()
        val senderSecretKey = identity.secretKey
        val senderPublicKey = identity.publicKey

        val response = getServerResponse(recipientIdentity)

        val res = initSenderGetSK(response, senderSecretKey)

        val assocData = lazySodium.toHex(
            CryptoUtils.concat(senderPublicKey.asBytes, res.ik.asBytes)
        )

        sessionKeyManager.setSessionKey(recipientIdentity, res.sk, false)
        sessionKeyManager.setAssocData(recipientIdentity, assocData)

        return InitSenderInfo(
            Sender = senderIdentity,
            IdentityKey = lazySodium.toHex(senderPublicKey.asBytes),
            EphemeralKey = lazySodium.toHex(res.ek.asBytes),
            OneTimeKey = res.otk,
            CipherText = encryptor.encrypt(
                message,
                sessionKeyManager.getEncryptionKey(recipientIdentity),
                assocData
            )
        )
    }

    /**
     * Get the shared key when receiving an initial message.
     */
    private suspend fun initRecvGetSk(
        req: InitSenderInfo,
        identitySecret: Key,
        preKeySecret: Key
    ): RecvSkResult {
        val senderIdentityKey = Key.fromHexString(req.IdentityKey)
        val ephemeral = Key.fromHexString(req.EphemeralKey)

        // Ed25519 -> X25519
        val senderX = ByteArray(32)
        lazySodium.cryptoSignEd25519PkToCurve25519(senderX, senderIdentityKey.asBytes)

        val recipientX = ByteArray(32)
        lazySodium.cryptoSignEd25519SkToCurve25519(recipientX, identitySecret.asBytes)

        val dh1 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh1, preKeySecret.asBytes, senderX)

        val dh2 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh2, recipientX, ephemeral.asBytes)

        val dh3 = ByteArray(32)
        lazySodium.cryptoScalarMult(dh3, preKeySecret.asBytes, ephemeral.asBytes)

        val sk: Key
        if (req.OneTimeKey != null) {
            val otkSecret = identityKeyManager.fetchAndWipeOneTimeSecretKey(req.OneTimeKey)
            val dh4 = ByteArray(32)
            lazySodium.cryptoScalarMult(dh4, otkSecret.asBytes, ephemeral.asBytes)

            sk = Key.fromBytes(blakeKdf(
                lazySodium,
                CryptoUtils.concat(dh1, dh2, dh3, dh4)
            ))
            for (i in dh4.indices) dh4[i] = 0
            CryptoUtils.wipe(lazySodium, otkSecret)
        } else {
            sk = Key.fromBytes(blakeKdf(
                lazySodium,
                CryptoUtils.concat(dh1, dh2, dh3)
            ))
        }

        for (i in dh1.indices) dh1[i] = 0
        for (i in dh2.indices) dh2[i] = 0
        for (i in dh3.indices) dh3[i] = 0
        for (i in recipientX.indices) recipientX[i] = 0

        return RecvSkResult(
            sender = req.Sender,
            sk = sk,
            ik = senderIdentityKey
        )
    }

    /**
     * Initialize keys for receiving an initial message.
     */
    suspend fun initRecv(req: InitSenderInfo): Pair<String, ByteArray> {
        val identity = identityKeyManager.getIdentityKeypair()
        val preKey = identityKeyManager.getPreKeypair()

        val res = initRecvGetSk(req, identity.secretKey, preKey.secretKey)

        val assocData = lazySodium.toHex(
            CryptoUtils.concat(res.ik.asBytes, identity.publicKey.asBytes)
        )

        return try {
            sessionKeyManager.setSessionKey(res.sender, res.sk, true)
            sessionKeyManager.setAssocData(res.sender, assocData)

            val decrypted = encryptor.decrypt(
                req.CipherText,
                sessionKeyManager.getEncryptionKey(res.sender, true),
                assocData
            )
            Pair(res.sender, decrypted)
        } catch (e: Exception) {
            sessionKeyManager.destroySessionKey(res.sender)
            throw e
        }
    }

    suspend fun encryptNext(recipient: String, message: ByteArray): String {
        return encryptor.encrypt(
            message,
            sessionKeyManager.getEncryptionKey(recipient, false),
            sessionKeyManager.getAssocData(recipient)
        )
    }

    suspend fun decryptNext(sender: String, encrypted: String): ByteArray {
        return encryptor.decrypt(
            encrypted,
            sessionKeyManager.getEncryptionKey(sender, true),
            sessionKeyManager.getAssocData(sender)
        )
    }

    private data class RecipientInitWithSK(
        val ik: Key,
        val ek: Key,
        val sk: Key,
        val otk: String?
    )

    private data class RecvSkResult(
        val sender: String,
        val sk: Key,
        val ik: Key
    )
}
