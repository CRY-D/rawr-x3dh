package com.mosfa.privacy.rawrx3dh.models

import kotlinx.serialization.Serializable

@Serializable
data class SignedPreKey(
    val Signature: String,
    val PreKey: String
)

@Serializable
data class InitServerInfo(
    val IdentityKey: String,
    val SignedPreKey: SignedPreKey,
    val OneTimeKey: String? = null
)

@Serializable
data class InitSenderInfo(
    val Sender: String,
    val IdentityKey: String,
    val EphemeralKey: String,
    val OneTimeKey: String? = null,
    val CipherText: String
)

@Serializable
data class SignedBundle(
    val signature: String,
    val bundle: List<String>
)
