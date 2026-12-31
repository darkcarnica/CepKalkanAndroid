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
// Prepare and verify the pinned DEX patches before Cargo starts compiling
// YARA-X. The wrapper's own build.rs runs too late to safely patch a normal
// dependency: Cargo may already have compiled YARA-X against unpatched protos.
val configureYaraPulleyBackend = tasks.register("configureYaraPulleyBackend") {
    val wrapperRoot = rootProject.layout.projectDirectory
        .dir("../third_party/yarax_android")
        .asFile
    val cargoManifest = wrapperRoot.resolve("Cargo.toml")
    val patchesRoot = wrapperRoot.resolve("yarax_patches")
    val yaraXRoot = patchesRoot.resolve("yara-x")
    val dexProto = yaraXRoot.resolve("lib/src/modules/protos/dex.proto")
    val dexParser = yaraXRoot.resolve("lib/src/modules/dex/parser.rs")

    doLast {
        fun runCommand(command: List<String>, workingDir: java.io.File): String {
            val process = try {
                ProcessBuilder(command)
                    .directory(workingDir)
                    .redirectErrorStream(true)
                    .start()
            } catch (error: Exception) {
                throw GradleException(
                    "Could not start ${command.joinToString(" ")} in $workingDir",
                    error
                )
            }

            val output = process.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val exitCode = process.waitFor()
            if (exitCode != 0) {
                throw GradleException(
                    "Command '${command.joinToString(" ")}' failed with exit code $exitCode:\n$output"
                )
            }
            return output
        }

        if (!cargoManifest.isFile || !patchesRoot.resolve("Makefile").isFile) {
            throw GradleException(
                "YARA-X Android wrapper or pinned patch set is missing under $wrapperRoot"
            )
        }

        // Initialise the exact nested revisions pinned by the wrapper repository.
        val submoduleOutput = runCommand(
            listOf("git", "submodule", "update", "--init", "--recursive"),
            wrapperRoot
        )
        if (submoduleOutput.isNotBlank()) {
            logger.lifecycle(submoduleOutput.trim())
        }

        val requiredProtoMarkers = listOf(
            "optional uint32 map_off = 10",
            "optional uint32 string_ids_size = 11",
            "optional uint32 string_ids_off = 12",
            "optional uint32 type_ids_size = 13",
            "optional uint32 type_ids_off = 14",
            "optional uint32 proto_ids_size = 15",
            "optional uint32 proto_ids_off = 16",
            "optional uint32 field_ids_size = 17",
            "optional uint32 field_ids_off = 18",
            "optional uint32 method_ids_size = 19",
            "optional uint32 method_ids_off = 20",
            "optional uint32 class_defs_size = 21",
            "optional uint32 class_defs_off = 22",
            "optional uint32 interfaces_off = 4",
            "repeated StringId string_ids = 10;",
            "message StringId {"
        )
        val requiredParserMarkers = listOf(
            "fn parse_string_ids(",
            "dex.string_ids = string_ids;",
            "item.set_interfaces_off(interfaces_off);",
            "result.set_map_off(header.map_off);",
            "result.set_string_ids_size(header.string_ids_size);",
            "result.set_string_ids_off(header.string_ids_off);",
            "result.set_type_ids_size(header.type_ids_size);",
            "result.set_type_ids_off(header.type_ids_off);",
            "result.set_proto_ids_size(header.proto_ids_size);",
            "result.set_proto_ids_off(header.proto_ids_off);",
            "result.set_field_ids_size(header.field_ids_size);",
            "result.set_field_ids_off(header.field_ids_off);",
            "result.set_method_ids_size(header.method_ids_size);",
            "result.set_method_ids_off(header.method_ids_off);",
            "result.set_class_defs_size(header.class_defs_size);",
            "result.set_class_defs_off(header.class_defs_off);",
            "result.set_data_size(header.data_size);",
            "result.set_data_off(header.data_off);"
        )

        fun missingDexMarkers(): List<String> {
            if (!dexProto.isFile || !dexParser.isFile) {
                return listOf("YARA-X DEX proto/parser source files")
            }
            val protoText = dexProto.readText()
            val parserText = dexParser.readText()
            return requiredProtoMarkers.filterNot(protoText::contains) +
                requiredParserMarkers.filterNot(parserText::contains)
        }

        var missingMarkers = missingDexMarkers()
        if (missingMarkers.isNotEmpty()) {
            // Never reset a modified third-party checkout to force a patch.
            // Repair only a clean checkout; fail closed on partial/unknown edits.
            val gitStatus = runCommand(
                listOf("git", "status", "--porcelain"),
                yaraXRoot
            ).trim()
            if (gitStatus.isNotEmpty()) {
                throw GradleException(
                    "YARA-X DEX patch is incomplete and the pinned source tree has local changes. " +
                        "Refusing to reset or overwrite it. Missing markers: ${missingMarkers.joinToString(", ")}. " +
                        "Git status:\n$gitStatus"
                )
            }

            val patchOutput = runCommand(listOf("make", "update-yarax"), patchesRoot)
            if (patchOutput.isNotBlank()) {
                logger.lifecycle(patchOutput.trim())
            }
            missingMarkers = missingDexMarkers()
        }

        if (missingMarkers.isNotEmpty()) {
            throw GradleException(
                "Pinned YARA-X DEX patches did not produce the required parser/protobuf API. " +
                    "Missing markers: ${missingMarkers.joinToString(", ")}"
            )
        }
        logger.lifecycle(
            "Verified YARA-X DEX parser/protobuf patches before Cargo compilation; DEX analysis remains enabled."
        )

        val original = cargoManifest.readText()
        val dependencyLine = Regex("""(?m)^yara-x\s*=\s*\{[^\r\n]*\}$""")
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

// Ensure the manifest and the complete DEX patch set are ready before
// Gradle fingerprints or invokes the Rust cargoNdkBuild task.
gradle.projectsEvaluated {
    project(":yarax_android").tasks.named("cargoNdkBuild") {
        dependsOn(configureYaraPulleyBackend)
    }
}
