package com.apkdecomp.app

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.util.Locale
import java.util.zip.ZipFile

data class ApkItemReport(
    val fileName: String,
    val sizeBytes: Long,
    val manifestFound: Boolean,
    val dexFiles: List<String>,
    val nativeLibraries: List<String>,
    val resourceFileCount: Int,
    val engines: List<String>,
    val analysisError: String? = null
)

data class FullAnalysisReport(
    val version: String,
    val createdUtc: String,
    val inputName: String,
    val inputSizeBytes: Long,
    val archiveType: String,
    val sha256: String,
    val apks: List<ApkItemReport>,
    val globalEngines: List<String>,
    val warnings: List<String>,
    val durationSeconds: Double
)

object ApkAnalyzer {

    const val VERSION = "4.2.1"
    private const val CHUNK_SIZE = 1024 * 1024
    private const val MAX_TOTAL_BYTES = 8L * 1024L * 1024L * 1024L
    private const val MAX_FILE_BYTES = 4L * 1024L * 1024L * 1024L
    private const val MAX_ENTRIES = 200_000
    private const val MAX_APKS = 100

    private val DRIVE_REGEX = Regex("^[A-Za-z]:")
    private val ROOT_DEX_REGEX = Regex("^classes(?:\\d+)?\\.dex$")

    val ENGINE_MARKERS: Map<String, List<String>> = linkedMapOf(
        "Unity IL2CPP" to listOf("libil2cpp.so", "global-metadata.dat"),
        "Unity Mono" to listOf("Assembly-CSharp.dll"),
        "Flutter" to listOf("libflutter.so", "libapp.so"),
        "React Native" to listOf("assets/index.android.bundle"),
        "Xamarin/.NET" to listOf("assemblies.blob", "assemblies.manifest"),
        "Cordova/Ionic" to listOf("cordova.js", "assets/www/"),
        "Unreal Engine" to listOf("libUE4.so", "libUnreal.so"),
        "Godot" to listOf("libgodot_android.so")
    )

    val ENGINE_HINTS: Map<String, String> = mapOf(
        "Unity IL2CPP" to "Native Unity code and metadata.",
        "Unity Mono" to "Managed Unity assemblies.",
        "Flutter" to "Flutter runtime and/or Dart application library.",
        "React Native" to "JavaScript bundle; may use Hermes bytecode.",
        "Xamarin/.NET" to "Managed .NET assemblies.",
        "Cordova/Ionic" to "Web application resources.",
        "Unreal Engine" to "Native Unreal Engine application.",
        "Godot" to "Godot game engine application."
    )

    fun formatSize(bytes: Long): String {
        var value = bytes.toDouble()
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        for (unit in units) {
            if (value < 1024.0 || unit == "TB") {
                return if (unit == "B") {
                    "${value.toLong()} B"
                } else {
                    String.format(Locale.US, "%.2f %s", value, unit)
                }
            }
            value /= 1024.0
        }
        return "$bytes B"
    }

    fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(CHUNK_SIZE)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun validateZipPath(name: String): String {
        if (name.isEmpty() || name.contains('\u0000')) {
            throw IllegalArgumentException("Empty or NUL-containing ZIP path.")
        }
        val normalized = name.replace('\\', '/')
        if (normalized.startsWith("/") || DRIVE_REGEX.containsMatchIn(normalized)) {
            throw IllegalArgumentException("Absolute ZIP path rejected: $name")
        }
        val segments = normalized.split("/")
        if (segments.any { it == "." || it == ".." }) {
            throw IllegalArgumentException("Unsafe path component rejected: $name")
        }
        return normalized
    }

    private fun checkMetadata(zipFile: ZipFile, warnings: MutableList<String>): Pair<Long, Int> {
        val entries = zipFile.entries().toList()
        if (entries.size > MAX_ENTRIES) {
            throw IllegalArgumentException("Too many ZIP entries: ${entries.size}")
        }

        var totalDeclared = 0L
        val seen = HashSet<String>(entries.size)

        for (entry in entries) {
            val normalized = validateZipPath(entry.name)
            val key = normalized.trimEnd('/').lowercase(Locale.ROOT)
            if (!seen.add(key)) {
                throw IllegalArgumentException("Duplicate ZIP entry: ${entry.name}")
            }

            if (entry.isDirectory) continue

            val size = entry.size
            val compSize = entry.compressedSize
            if (size >= 0) {
                if (size > MAX_FILE_BYTES) {
                    throw IllegalArgumentException("ZIP entry exceeds per-file limit: ${entry.name}")
                }
                totalDeclared += size
                if (totalDeclared > MAX_TOTAL_BYTES) {
                    throw IllegalArgumentException("Maximum declared unpacked archive size exceeded.")
                }
                if (compSize > 0) {
                    val ratio = size.toDouble() / compSize.toDouble()
                    if (ratio > 1000.0) {
                        warnings.add("High compression ratio (${ratio.toInt()}:1): ${entry.name}")
                    }
                }
            }
        }
        return totalDeclared to entries.size
    }

    private fun detectEngines(names: List<String>): List<String> {
        val normalized = names.map { it.replace('\\', '/') }.toSet()
        val basenames = normalized.map { it.substringAfterLast('/') }.toSet()
        val detected = mutableListOf<String>()

        for ((engine, markers) in ENGINE_MARKERS) {
            var found = false
            for (marker in markers) {
                found = when {
                    marker.endsWith("/") -> normalized.any { it.startsWith(marker) }
                    marker.contains("/") -> marker in normalized || normalized.any { it.endsWith("/$marker") }
                    else -> marker in basenames
                }
                if (found) break
            }
            if (found) detected.add(engine)
        }
        return detected
    }

    private fun analyzeSingleApk(apkFile: File, displayName: String): ApkItemReport {
        var fileSize = 0L
        return try {
            fileSize = apkFile.length()
            val names = mutableListOf<String>()
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    names.add(entries.nextElement().name.replace('\\', '/'))
                }
            }
            val manifestFound = "AndroidManifest.xml" in names
            val dexFiles = names.filter { ROOT_DEX_REGEX.matches(it) }.sorted()
            val nativeLibs = names.filter { it.endsWith(".so") }.sorted()
            val resourceCount = names.count { it.startsWith("res/") }
            val engines = detectEngines(names)

            ApkItemReport(
                fileName = displayName,
                sizeBytes = fileSize,
                manifestFound = manifestFound,
                dexFiles = dexFiles,
                nativeLibraries = nativeLibs,
                resourceFileCount = resourceCount,
                engines = engines
            )
        } catch (exc: Exception) {
            ApkItemReport(
                fileName = displayName,
                sizeBytes = fileSize,
                manifestFound = false,
                dexFiles = emptyList(),
                nativeLibraries = emptyList(),
                resourceFileCount = 0,
                engines = emptyList(),
                analysisError = exc.message ?: exc.javaClass.simpleName
            )
        }
    }

    fun analyzeArchive(sourceFile: File, displayName: String, workDir: File): FullAnalysisReport {
        val startNs = System.nanoTime()
        val warnings = mutableListOf<String>()
        val sha256 = sha256File(sourceFile)
        val inputSize = sourceFile.length()

        val apkReports = mutableListOf<ApkItemReport>()
        val archiveType: String
        val tempExtractDir = File(workDir, "splits_${System.currentTimeMillis()}")

        try {
            ZipFile(sourceFile).use { archive ->
                checkMetadata(archive, warnings)
                val allNames = archive.entries().toList().map { it.name.replace('\\', '/') }
                val isSingleApk = "AndroidManifest.xml" in allNames

                if (isSingleApk) {
                    archiveType = "Single APK"
                    apkReports.add(analyzeSingleApk(sourceFile, displayName))
                } else {
                    archiveType = "APK Bundle (XAPK / APKS)"
                    val apkEntries = archive.entries().toList().filter {
                        !it.isDirectory && it.name.lowercase(Locale.ROOT).endsWith(".apk")
                    }
                    if (apkEntries.isEmpty()) {
                        throw IllegalArgumentException("Keine APK-Dateien im Bundle gefunden.")
                    }
                    if (apkEntries.size > MAX_APKS) {
                        throw IllegalArgumentException("Zu viele APK-Dateien im Bundle (${apkEntries.size} > $MAX_APKS).")
                    }

                    tempExtractDir.mkdirs()
                    var totalCopied = 0L
                    val extractedPairs = mutableListOf<Pair<File, String>>()

                    for ((idx, entry) in apkEntries.withIndex()) {
                        val safeName = validateZipPath(entry.name).substringAfterLast('/')
                        if (safeName.isEmpty() || safeName == "." || safeName == "..") {
                            warnings.add("Übersprungen (${entry.name}): ungültiger Dateiname.")
                            continue
                        }
                        val outFile = File(tempExtractDir, "${idx}_$safeName")
                        try {
                            archive.getInputStream(entry).use { input ->
                                FileOutputStream(outFile).use { output ->
                                    val buf = ByteArray(CHUNK_SIZE)
                                    var copied = 0L
                                    while (true) {
                                        val read = input.read(buf)
                                        if (read <= 0) break
                                        copied += read
                                        totalCopied += read
                                        if (copied > MAX_FILE_BYTES || totalCopied > MAX_TOTAL_BYTES) {
                                            throw IllegalArgumentException("Größenlimit beim Entpacken überschritten.")
                                        }
                                        output.write(buf, 0, read)
                                    }
                                }
                            }
                            ZipFile(outFile).use { inner ->
                                checkMetadata(inner, warnings)
                            }
                            extractedPairs.add(outFile to safeName)
                        } catch (exc: Exception) {
                            outFile.delete()
                            warnings.add("Übersprungen (${entry.name}): ${exc.message}")
                        }
                    }

                    if (extractedPairs.isEmpty()) {
                        throw IllegalArgumentException("Keine gültige APK-Datei konnte extrahiert werden.")
                    }

                    extractedPairs.sortWith(
                        compareBy<Pair<File, String>> { it.second.lowercase(Locale.ROOT) != "base.apk" }
                            .thenBy { it.second.lowercase(Locale.ROOT) }
                    )

                    for ((file, name) in extractedPairs) {
                        apkReports.add(analyzeSingleApk(file, name))
                    }
                }
            }
        } finally {
            tempExtractDir.deleteRecursively()
        }

        val globalEngines = linkedSetOf<String>()
        for (apk in apkReports) {
            globalEngines.addAll(apk.engines)
        }

        val duration = (System.nanoTime() - startNs) / 1_000_000_000.0
        val roundedDuration = Math.round(duration * 100.0) / 100.0

        return FullAnalysisReport(
            version = VERSION,
            createdUtc = Instant.now().toString(),
            inputName = displayName,
            inputSizeBytes = inputSize,
            archiveType = archiveType,
            sha256 = sha256,
            apks = apkReports,
            globalEngines = globalEngines.toList(),
            warnings = warnings,
            durationSeconds = roundedDuration
        )
    }
}
