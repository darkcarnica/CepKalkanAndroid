plugins {
    id("com.android.application") version "9.4.0" apply false
}

// Çeri Android includes YARA-X through the yarax_android JNI wrapper.
// The upstream YARA-X wrapper defaults to Wasmtime's Cranelift JIT. On
// Android 8 arm64, the JIT's instruction-cache synchronization calls
// membarrier(2); the app seccomp policy can terminate the process with
// SIGSYS before the syscall can return an unsupported-kernel error.
//
// Use YARA-X's supported Pulley bytecode interpreter backend instead. It
// preserves WebAssembly rule-condition evaluation while avoiding JIT code
// generation, executable-memory pages, and the blocked membarrier syscall.
// Patch the checked-out submodule manifest in a reproducible Gradle task so
// CI and local builds use the same backend without modifying the submodule.
val configureYaraPulleyBackend = tasks.register("configureYaraPulleyBackend") {
    val cargoManifest = rootProject.layout.projectDirectory
        .file("../third_party/yarax_android/Cargo.toml")
        .asFile

    doLast {
        if (!cargoManifest.isFile) {
            throw GradleException("YARA-X Android wrapper Cargo.toml was not found: $cargoManifest")
        }

        val original = cargoManifest.readText()
        val dependencyLine = Regex("""(?m)^yara-x\\s*=\\s*\\{[^\\r\\n]*\\}$""")
            .find(original)
            ?: throw GradleException("Could not locate the yara-x dependency in $cargoManifest")

        if (dependencyLine.value.contains("\"pulley\"")) {
            logger.lifecycle("YARA-X Pulley interpreter backend is already enabled.")
        } else {
            val marker = "\"generate-proto-code\""
            if (!dependencyLine.value.contains(marker)) {
                throw GradleException("Could not safely locate the YARA-X feature list in $cargoManifest")
            }

            val updatedLine = dependencyLine.value.replace(marker, "$marker, \"pulley\"")
            cargoManifest.writeText(original.replaceRange(dependencyLine.range, updatedLine))
            logger.lifecycle("Enabled YARA-X Pulley interpreter backend for Android native builds.")
        }
    }
}

// Ensure the manifest is patched before Gradle fingerprints cargoNdkBuild inputs.
gradle.projectsEvaluated {
    project(":yarax_android").tasks.named("cargoNdkBuild") {
        dependsOn(configureYaraPulleyBackend)
    }
}
