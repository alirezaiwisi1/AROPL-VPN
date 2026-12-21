import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// The release key, from android/key.properties (never in Git: CI writes it
// from the repository's secrets). storeFile, storePassword, keyAlias,
// keyPassword.
val releaseKey = Properties().apply {
    val file = rootProject.file("key.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

android {
    namespace = "com.arman.firefoxvpn"
    compileSdk = flutter.compileSdkVersion
    // The NDK installed here (Flutter's default, 28.x, is not).
    ndkVersion = "30.0.16248370"

    // The native libraries (the Go core, Flutter's engine, the app's code)
    // are compressed inside the APK, as zip files are: a third of the
    // download (33 MB to about 14 MB for arm64). Android unpacks them when it
    // installs the app, which takes a little more room on the phone. The
    // files themselves do not change.
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    // hev-socks5-tunnel, which the VPN runs (Tun2Socks.kt).
    externalNativeBuild {
        ndkBuild {
            path = file("../hev-socks5-tunnel/Android.mk")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // Keep AROPL installable beside the upstream Arman VPN app.
        applicationId = "com.alirezaiwisi1.aropl.vpn"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        // The core's aar is built for API 24 (gomobile bind -androidapi 24).
        minSdk = maxOf(24, flutter.minSdkVersion)
        targetSdk = flutter.targetSdkVersion
        // The build number from pubspec.yaml; each APK's own versionCode is
        // set from it below (androidComponents.onVariants), not Flutter's
        // 1000 × ABI + build number.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        externalNativeBuild {
            ndkBuild {
                targets += "hev-socks5-tunnel"
                // REV_ID: its version, which it would ask Git for.
                arguments += listOf("REV_ID=2.21.0", "APP_SUPPORT_FLEXIBLE_PAGE_SIZES=true")
                // The class its native methods bind to.
                cFlags += listOf("-O3", "-DPKGNAME=com/arman/firefoxvpn", "-DCLSNAME=Tun2Socks")
            }
        }
    }

    signingConfigs {
        create("release") {
            if (!releaseKey.isEmpty) {
                storeFile = file(releaseKey.getProperty("storeFile"))
                storePassword = releaseKey.getProperty("storePassword")
                keyAlias = releaseKey.getProperty("keyAlias")
                keyPassword = releaseKey.getProperty("keyPassword")
            }
        }
    }

    // The JVM unit tests (src/test) run on the release build CI makes anyway
    // (AGP 9 makes them for this one build type only).
    testBuildType = "release"

    buildTypes {
        release {
            // Signed with the release key; without key.properties (a fork,
            // a machine without the key) with the debug key, which cannot
            // update an installed release.
            signingConfig = signingConfigs.getByName(if (releaseKey.isEmpty) "debug" else "release")
            if (releaseKey.isEmpty) {
                logger.warn("WARNING: no android/key.properties: this release APK is signed with the DEBUG key and cannot update an installed AROPL VPN. Do not share it.")
            }
        }
    }
}

// Flutter's plugin points CMake at an empty project, to make the Android plugin
// download the NDK, unless it sees a CMake build or `flutter build` found the NDK
// installed (so `gradlew` and Android Studio get it); two native builds are refused.
androidComponents {
    finalizeDsl { it.externalNativeBuild.cmake.path = null }
    // Each APK's versionCode: 100000 + build number × 10 + its ABI's digit,
    // 0 for the universal APK (no ABI filter), 1 armeabi-v7a, 2 arm64-v8a,
    // 4 x86_64 (Flutter's own ABI numbers). For 1.0.38+292: universal
    // 102920, armeabi-v7a 102921, arm64-v8a 102922, x86_64 102924.
    // - Every one is above the codes shipped before (universal 9000 + build
    //   up to 9284, split 1000 × ABI + build up to 4284), so a phone with the
    //   universal APK installed updates to its own processor's APK.
    // - A build's universal APK is below the same build's split APKs, and
    //   above every earlier build's: the in-app update always takes the
    //   phone's own APK (app/lib/core/updates.dart), and a newer universal
    //   APK still installs over an older split one.
    // This block runs after Flutter's plugin set 1000 × ABI + build number
    // for --split-per-abi, so its value wins.
    val abiDigits = mapOf("armeabi-v7a" to 1, "arm64-v8a" to 2, "x86_64" to 4)
    val build = flutter.versionCode
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters.firstOrNull {
                it.filterType == com.android.build.api.variant.FilterConfiguration.FilterType.ABI
            }?.identifier
            val digit = if (abi == null) 0 else abiDigits[abi]
                ?: throw GradleException("No versionCode digit for the ABI $abi")
            output.versionCode.set(Math.addExact(100000, Math.multiplyExact(build, 10)) + digit)
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // The Go core: `gomobile bind -target=android -androidapi 24
    // -o app/android/app/libs/core.aar ./mobile` in core/ (see app/README.md).
    implementation(files("libs/core.aar"))
    // ProxyController: the browser sign-in's WebView uses the core's
    // sign-in proxy. The version webview_flutter_android itself uses.
    implementation("androidx.webkit:webkit:1.15.0")
    // JVM unit tests (src/test): ./gradlew :app:testReleaseUnitTest.
    testImplementation("junit:junit:4.13.2")
}
