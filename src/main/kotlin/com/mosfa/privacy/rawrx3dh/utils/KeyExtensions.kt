package com.mosfa.privacy.rawrx3dh.utils

import com.goterl.lazysodium.utils.Key

fun String.toKey(): Key {
    return Key.fromHexString(this)
}
