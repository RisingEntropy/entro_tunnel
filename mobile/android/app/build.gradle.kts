import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

android {
    namespace = "com.entrotunnel.android"
    compileSdk { version = release(36) { minorApiLevel = 1 } }
    // Must match an installed NDK (SDK Manager → SDK Tools → NDK).
    ndkVersion = "30.0.14904198"

    defaultConfig {
        applicationId = "com.entrotunnel.android"
        minSdk = 24 // keep in step with API in build-rust.sh
        targetSdk = 35
        versionCode = 10306
        versionName = "1.3.6"
        ndk { abiFilters += abis }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
}

// ---- Rust core (../rust) -----------------------------------------------------

abstract class CargoBuild @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection
    @get:Input abstract val command: ListProperty<String>
    @get:Input abstract val env: MapProperty<String, String>
    /** Appended to [command] when set by the Android plugin. */
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction
    fun run() {
        val cmd = command.get().map { if (it == "{out}") out.get().asFile.path else it }
        exec.exec {
            commandLine(cmd)
            environment(env.get())
        }
    }
}

val rustSources = files(
    fileTree("../rust") { include("src/**", "Cargo.toml", "Cargo.lock") },
    fileTree("../../../core") { include("**/*.rs", "**/Cargo.toml"); exclude("**/target/**") },
    "../../../Cargo.toml",
    "../build-rust.sh",
)

val cargoBuild = tasks.register<CargoBuild>("cargoBuild") {
    description = "Builds libentrotunnel_jni.so for every ABI."
    sources.from(rustSources)
    command.set(listOf("bash", file("../build-rust.sh").path, "{out}") + abis)
    env.put("ANDROID_NDK_HOME", androidComponents.sdkComponents.ndkDirectory.map { it.asFile.path })
}

androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoBuild, CargoBuild::out)
}

// The unit tests load the same native code, built for this machine, so that the
// Kotlin ⇄ Rust boundary is exercised for real without a device.
val cargoHost = tasks.register<Exec>("cargoBuildHost") {
    workingDir = file("../rust")
    commandLine("${System.getProperty("user.home")}/.cargo/bin/cargo", "build", "--locked", "--lib")
}
tasks.withType<Test>().configureEach {
    dependsOn(cargoHost)
    systemProperty("java.library.path", file("../rust/target/debug").path)
    // Optional: a client.toml for tests against a real server.
    System.getenv("ET_TEST_TOML")?.let { environment("ET_TEST_TOML", it) }
    outputs.upToDateWhen { false }
}

dependencies {
    implementation("androidx.core:core-ktx:1.18.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.ui:ui:1.9.2")
    implementation("androidx.compose.foundation:foundation:1.9.2")
    implementation("androidx.compose.material3:material3:1.3.0")
    implementation("androidx.compose.material:material-icons-core:1.7.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    testImplementation("junit:junit:4.13.2")
}
