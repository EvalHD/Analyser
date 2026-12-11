package com.apkdecomp.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.apkdecomp.app.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var currentReport: FullAnalysisReport? = null

    private val openFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            startAnalysis(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnSelectFile.setOnClickListener {
            openFileLauncher.launch(arrayOf("*/*"))
        }

        binding.btnCopySha.setOnClickListener {
            val sha = currentReport?.sha256 ?: return@setOnClickListener
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("SHA-256", sha))
            Toast.makeText(this, "SHA-256 kopiert", Toast.LENGTH_SHORT).show()
        }

        binding.btnExportJson.setOnClickListener { exportReport("json", "application/json") }
        binding.btnExportHtml.setOnClickListener { exportReport("html", "text/html") }
        binding.btnExportTxt.setOnClickListener { exportReport("txt", "text/plain") }
    }

    private fun getFileName(uri: Uri): String {
        var name = "input.apk"
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    name = cursor.getString(idx) ?: name
                }
            }
        }
        return name
    }

    private fun startAnalysis(uri: Uri) {
        binding.progressBar.visibility = View.VISIBLE
        binding.btnSelectFile.isEnabled = false
        binding.resultsContainer.visibility = View.GONE
        binding.tvStatus.text = getString(R.string.status_analyzing)

        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val displayName = getFileName(uri)
                val tempInput = File(cacheDir, "input_${System.currentTimeMillis()}.zip")
                try {
                    contentResolver.openInputStream(uri)?.use { input ->
                        FileOutputStream(tempInput).use { output ->
                            input.copyTo(output, bufferSize = 1024 * 256)
                        }
                    } ?: throw IllegalStateException("Datei konnte nicht geöffnet werden.")

                    Result.success(ApkAnalyzer.analyzeArchive(tempInput, displayName, cacheDir))
                } catch (exc: Exception) {
                    Result.failure(exc)
                } finally {
                    tempInput.delete()
                }
            }

            binding.progressBar.visibility = View.GONE
            binding.btnSelectFile.isEnabled = true

            result.onSuccess { report ->
                currentReport = report
                renderReport(report)
                binding.tvStatus.text = "Analyse abgeschlossen in ${report.durationSeconds}s."
                binding.resultsContainer.visibility = View.VISIBLE
            }.onFailure { error ->
                currentReport = null
                binding.tvStatus.text = "Fehler bei der Analyse: ${error.message}"
                Toast.makeText(this@MainActivity, "Analyse fehlgeschlagen", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun renderReport(report: FullAnalysisReport) {
        binding.tvOverview.text = buildString {
            appendLine("Datei:   ${report.inputName}")
            appendLine("Typ:     ${report.archiveType}")
            appendLine("Größe:   ${ApkAnalyzer.formatSize(report.inputSizeBytes)}")
            appendLine("APKs:    ${report.apks.size}")
            appendLine("Dauer:   ${report.durationSeconds}s")
            append("SHA-256: ${report.sha256}")
        }

        if (report.warnings.isNotEmpty()) {
            binding.cardWarnings.visibility = View.VISIBLE
            binding.tvWarnings.text = report.warnings.joinToString("\n") { "• $it" }
        } else {
            binding.cardWarnings.visibility = View.GONE
        }

        binding.tvEngines.text = if (report.globalEngines.isEmpty()) {
            "Keine bekannte Engine erkannt (Standard Android / nativ)."
        } else {
            report.globalEngines.joinToString("\n\n") { engine ->
                val hint = ApkAnalyzer.ENGINE_HINTS[engine] ?: ""
                "• $engine\n  $hint"
            }
        }

        binding.tvApks.text = report.apks.joinToString("\n\n────────────────────────\n\n") { apk ->
            buildString {
                appendLine("${apk.fileName} (${ApkAnalyzer.formatSize(apk.sizeBytes)})")
                appendLine("  Manifest:    ${if (apk.manifestFound) "Ja" else "Nein"}")
                appendLine("  DEX-Dateien: ${apk.dexFiles.size}")
                appendLine("  Native Libs: ${apk.nativeLibraries.size}")
                appendLine("  Ressourcen:  ${apk.resourceFileCount}")
                appendLine("  Engines:     ${apk.engines.joinToString(", ").ifEmpty { "Keine" }}")
                if (apk.analysisError != null) {
                    appendLine("  Fehler:      ${apk.analysisError}")
                }
                if (apk.nativeLibraries.isNotEmpty()) {
                    val preview = apk.nativeLibraries.take(8).joinToString("\n    ")
                    appendLine("  Libs (Auszug):\n    $preview")
                    if (apk.nativeLibraries.size > 8) {
                        appendLine("    … (+${apk.nativeLibraries.size - 8} weitere)")
                    }
                }
            }.trimEnd()
        }
    }

    private fun exportReport(ext: String, mimeType: String) {
        val report = currentReport ?: return
        val content = when (ext) {
            "json" -> ReportGenerator.toJson(report)
            "html" -> ReportGenerator.toHtml(report)
            else -> ReportGenerator.toText(report)
        }

        try {
            val reportsDir = File(cacheDir, "reports").apply { mkdirs() }
            val outFile = File(reportsDir, "REPORT.$ext")
            outFile.writeText(content, Charsets.UTF_8)

            val uri = FileProvider.getUriForFile(this, "${packageName}.fileprovider", outFile)
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(shareIntent, "Bericht teilen (REPORT.$ext)"))
        } catch (exc: Exception) {
            Toast.makeText(this, "Export-Fehler: ${exc.message}", Toast.LENGTH_LONG).show()
        }
    }
}
