plugins {
    kotlin("jvm") version "2.0.0"
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation(libs.nimbus.jose)
    // implementation("com.jcraft:jsch:0.1.55")
    testImplementation("net.i2p.crypto:eddsa:0.3.0")
    implementation(group = "com.google.crypto.tink", name = "tink", version = "1.13.0")
    implementation("org.slf4j:slf4j-api:2.0.13")
}
