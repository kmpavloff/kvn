import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// The Go core (docs/CORE-API.md), built by `make android` into the
// repository's build/mobile; -Pkvn.aar=/path overrides it.
val kvnAar: String =
    (project.findProperty("kvn.aar") as String?)
        ?: rootProject.file("../../build/mobile/kvn.aar").absolutePath

// Release signing (site/README.md): app/android/key.properties (not in
// git) names the keystore (storeFile, an absolute path outside the
// repository) and keyAlias; the password (the same for the store and the
// key) comes from the environment, KVN_ANDROID_KEYSTORE_PASSWORD. Without
// the file release builds are signed with the debug key, as before, so
// development builds work anywhere; tool/release.sh refuses such APKs.
val keyPropertiesFile = rootProject.file("key.properties")
val releaseKey: Properties? =
    if (keyPropertiesFile.exists()) {
        Properties().apply { keyPropertiesFile.inputStream().use { load(it) } }
    } else {
        null
    }
val keystorePassword: String? = System.getenv("KVN_ANDROID_KEYSTORE_PASSWORD")?.takeIf { it.isNotEmpty() }

android {
    namespace = "ru.fourqube.kvn.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "ru.fourqube.kvn.app"
        minSdk = 24 // the core's AAR is built for API 24 (Makefile ANDROID_API)
        targetSdk = 35
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        // The core's native library exists for these ABIs only. With
        // --split-per-abi Flutter sets the ABI splits itself (and the two
        // cannot be combined); pass --target-platform android-arm64,android-x64.
        if (!project.hasProperty("split-per-abi")) {
            ndk {
                abiFilters += listOf("arm64-v8a", "x86_64")
            }
        }
    }

    signingConfigs {
        if (releaseKey != null) {
            create("release") {
                val store = releaseKey.getProperty("storeFile")?.trim()
                val alias = releaseKey.getProperty("keyAlias")?.trim()
                if (store.isNullOrEmpty() || alias.isNullOrEmpty()) {
                    throw GradleException("${keyPropertiesFile.path}: storeFile and keyAlias are required")
                }
                storeFile = file(store)
                keyAlias = alias
                // A missing password fails the release build in
                // validateSigningRelease below, not the configuration:
                // debug builds do not need it.
                storePassword = keystorePassword ?: ""
                keyPassword = keystorePassword ?: ""
            }
        }
    }

    buildTypes {
        release {
            signingConfig =
                if (releaseKey != null) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    packaging {
        jniLibs {
            // Compress the native libraries in the APK: the app is
            // distributed as an APK file, where the download size matters
            // more than the space of the libraries extracted on install
            // (libgojni.so: 35 MB stored vs. about a third compressed).
            useLegacyPackaging = true
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation(files(kvnAar))
    // QR scanning from the camera and decoding QR images (Apache 2.0,
    // works without Google Play services).
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}

flutter {
    source = "../.."
}

// With key.properties a release build never falls back to the debug key:
// without the password it stops before signing.
if (releaseKey != null) {
    tasks.matching { it.name == "validateSigningRelease" }.configureEach {
        doFirst {
            if (keystorePassword == null) {
                throw GradleException(
                    "Release signing: ${keyPropertiesFile.path} exists but KVN_ANDROID_KEYSTORE_PASSWORD is not set",
                )
            }
        }
    }
}
