plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.aibridge.android"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.aibridge.android"
        minSdk = 30
        targetSdk = 34
        versionCode = 19
        versionName = "4.1.0"
        resourceConfigurations += listOf("en", "ar")
        val ghRepo = (project.findProperty("custrollGithubRepo") as String? ?: "sheko404/custroll").trim()
        val defaultServer = (project.findProperty("custrollServerUrl") as String? ?: "").trim()
        buildConfigField("String", "GITHUB_REPO", "\"$ghRepo\"")
        buildConfigField("String", "DEFAULT_SERVER_URL", "\"$defaultServer\"")
    }

    buildFeatures {
        buildConfig = true
    }

    val releaseKeystoreFile = (project.findProperty("custrollKeystoreFile") as String?
        ?: System.getenv("KEYSTORE_FILE")
        ?: "").trim()
    val releaseKeystorePassword = (project.findProperty("custrollKeystorePassword") as String?
        ?: System.getenv("KEYSTORE_PASSWORD")
        ?: "").trim()
    val releaseKeyAlias = (project.findProperty("custrollKeyAlias") as String?
        ?: System.getenv("KEY_ALIAS")
        ?: "").trim()
    val releaseKeyPassword = (project.findProperty("custrollKeyPassword") as String?
        ?: System.getenv("KEY_PASSWORD")
        ?: "").trim()

    val hasReleaseSigning = releaseKeystoreFile.isNotEmpty() &&
        file(releaseKeystoreFile).isFile &&
        releaseKeystorePassword.isNotEmpty() &&
        releaseKeyAlias.isNotEmpty() &&
        releaseKeyPassword.isNotEmpty()

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = file(releaseKeystoreFile)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // Never fall back to the debug keystore for release builds.
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    gradle.taskGraph.whenReady {
        val buildingRelease = allTasks.any { t ->
            val n = t.name
            n.contains("Release") && (n.startsWith("assemble") || n.startsWith("bundle") || n.startsWith("package"))
        }
        if (buildingRelease && !hasReleaseSigning) {
            throw GradleException(
                "Release signing configuration is missing or invalid. " +
                    "Set KEYSTORE_FILE (existing keystore path), KEYSTORE_PASSWORD, KEY_ALIAS, and KEY_PASSWORD " +
                    "(or GitHub Actions secrets KEYSTORE_BASE64, KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD). " +
                    "Falling back to the debug keystore for release builds is disabled."
            )
        }
    }

    packaging {
        dex {
            useLegacyPackaging = true
        }
        resources {
            excludes += setOf(
                "DebugProbesKt.bin",
                "META-INF/*.kotlin_module",
                "META-INF/*.version",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/AL2.0",
                "META-INF/LGPL2.1",
                "kotlin-tooling-metadata.json",
                "kotlin/**/*.kotlin_builtins"
            )
        }
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    testImplementation("junit:junit:4.13.2")
}
