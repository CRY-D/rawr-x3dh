plugins {
    kotlin("jvm") version "1.9.22"
    kotlin("plugin.serialization") version "1.9.22"
}

group = "com.mosfa.privacy"
version = "0.2.0"

repositories {
    google()
    mavenCentral()
}

dependencies {
    // Targeted for Android
    implementation("com.goterl:lazysodium-android:5.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.5.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.1")

    // Android dependencies
    compileOnly("com.google.android:android:4.1.1.4")
    compileOnly("androidx.security:security-crypto:1.1.0-alpha06")

    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
}
