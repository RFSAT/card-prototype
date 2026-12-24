plugins { id("com.android.application") }

// The one place to change the app version. Raise it for every new version: the build number follows from it.
val appVersion = "0.1.1"
val appVersionCode = appVersion.split(".").map { it.toInt() }.let { (a, b, c) -> a * 10000 + b * 100 + c }

android {
    namespace = "com.rfsat.signingcard"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.SigningCard"
        minSdk = 30 // first version that can tie a key to a strong biometric check for every use
        targetSdk = 36
        versionCode = appVersionCode
        versionName = appVersion
    }
    signingConfigs {
        create("release") {
            // Same secret names as the other RFSAT apps.
            val ks = System.getenv("KEYSTORE_FILE")
            if (!ks.isNullOrBlank()) {
                storeFile = file(ks)
                storePassword = System.getenv("STORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }
    // Release only: the tests run on the release build and there is no debug build at all (see the end of this file).
    testBuildType = "release"
    buildTypes {
        release {
            isMinifyEnabled = false
            if (!System.getenv("KEYSTORE_FILE").isNullOrBlank()) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { viewBinding = true }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("com.google.android.material:material:1.13.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

tasks.withType<Test>().configureEach {
    // Optional: -PbankDir=<folder with server/server.js> runs the same tests against the real lab bank.
    providers.gradleProperty("bankDir").orNull?.let { systemProperty("bank.dir", it) }
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

androidComponents {
    beforeVariants(selector().withBuildType("debug")) { it.enable = false }
}
