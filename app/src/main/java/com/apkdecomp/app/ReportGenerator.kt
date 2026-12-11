package com.apkdecomp.app

import org.json.JSONArray
import org.json.JSONObject

object ReportGenerator {

    private fun escapeHtml(text: String): String {
        return text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
    }

    fun toJson(report: FullAnalysisReport): String {
        val root = JSONObject()
        root.put("version", report.version)
        root.put("created", report.createdUtc)
        root.put("input", report.inputName)
        root.put("input_size_bytes", report.inputSizeBytes)
        root.put("archive_type", report.archiveType)
        root.put("sha256", report.sha256)
        root.put("duration_seconds", report.durationSeconds)
        root.put("engines", JSONArray(report.globalEngines))
        root.put("warnings", JSONArray(report.warnings))

        val apksArr = JSONArray()
        for (apk in report.apks) {
            val obj = JSONObject()
            obj.put("file", apk.fileName)
            obj.put("size", apk.sizeBytes)
            obj.put("manifest_found", apk.manifestFound)
            obj.put("dex_files", JSONArray(apk.dexFiles))
            obj.put("native_libraries", JSONArray(apk.nativeLibraries))
            obj.put("resource_file_count", apk.resourceFileCount)
            obj.put("engines", JSONArray(apk.engines))
            obj.put("analysis_error", apk.analysisError ?: JSONObject.NULL)
            apksArr.put(obj)
        }
        root.put("apks", apksArr)
        return root.toString(2)
    }

    fun toText(report: FullAnalysisReport): String {
        val sb = StringBuilder()
        sb.appendLine("apkdecomp ${report.version}")
        sb.appendLine("Created: ${report.createdUtc}")
        sb.appendLine("Input: ${report.inputName} (${ApkAnalyzer.formatSize(report.inputSizeBytes)})")
        sb.appendLine("Type: ${report.archiveType}")
        sb.appendLine("SHA-256: ${report.sha256}")
        sb.appendLine()
        sb.appendLine("APK FILES")
        for (apk in report.apks) {
            sb.appendLine(
                "- ${apk.fileName} (${ApkAnalyzer.formatSize(apk.sizeBytes)}); " +
                    "Manifest=${if (apk.manifestFound) "Yes" else "No"}; " +
                    "DEX=${apk.dexFiles.size}; Native=${apk.nativeLibraries.size}; " +
                    "Res=${apk.resourceFileCount}"
            )
            if (apk.engines.isNotEmpty()) {
                sb.appendLine("  Engines: ${apk.engines.joinToString(", ")}")
            }
            if (apk.analysisError != null) {
                sb.appendLine("  Error: ${apk.analysisError}")
            }
        }
        sb.appendLine()
        sb.appendLine("GLOBAL ENGINES")
        if (report.globalEngines.isEmpty()) {
            sb.appendLine("No known engine detected.")
        } else {
            for (engine in report.globalEngines) {
                val hint = ApkAnalyzer.ENGINE_HINTS[engine] ?: ""
                sb.appendLine("- $engine: $hint")
            }
        }
        if (report.warnings.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("WARNINGS")
            report.warnings.forEach { sb.appendLine("- $it") }
        }
        sb.appendLine()
        sb.appendLine("Duration: ${report.durationSeconds} seconds")
        return sb.toString()
    }

    fun toHtml(report: FullAnalysisReport): String {
        val rows = report.apks.joinToString("") { apk ->
            "<tr>" +
                "<td>${escapeHtml(apk.fileName)}</td>" +
                "<td>${escapeHtml(ApkAnalyzer.formatSize(apk.sizeBytes))}</td>" +
                "<td>${if (apk.manifestFound) "Yes" else "No"}</td>" +
                "<td>${apk.dexFiles.size}</td>" +
                "<td>${apk.nativeLibraries.size}</td>" +
                "<td>${escapeHtml(apk.engines.joinToString(", ").ifEmpty { "None" })}</td>" +
                "</tr>"
        }

        val enginesHtml = if (report.globalEngines.isEmpty()) {
            "<li>None detected</li>"
        } else {
            report.globalEngines.joinToString("") { engine ->
                val hint = ApkAnalyzer.ENGINE_HINTS[engine] ?: ""
                "<li><b>${escapeHtml(engine)}:</b> ${escapeHtml(hint)}</li>"
            }
        }

        val warningsHtml = if (report.warnings.isEmpty()) {
            "<li>No warnings</li>"
        } else {
            report.warnings.joinToString("") { "<li>${escapeHtml(it)}</li>" }
        }

        return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>apkdecomp ${escapeHtml(report.version)} report</title>
<style>
body{font-family:Arial,sans-serif;max-width:1000px;margin:28px auto;padding:0 16px;background:#f4f6f8;color:#222}
section{background:#fff;padding:18px;margin:14px 0;border-radius:10px;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left}
</style></head><body>
<h1>apkdecomp ${escapeHtml(report.version)}</h1>
<section><h2>Input</h2>
<p><b>File:</b> ${escapeHtml(report.inputName)} (${escapeHtml(ApkAnalyzer.formatSize(report.inputSizeBytes))})</p>
<p><b>Type:</b> ${escapeHtml(report.archiveType)}</p>
<p><b>SHA-256:</b> <code>${escapeHtml(report.sha256)}</code></p></section>
<section><h2>APK files</h2>
<table><tr><th>File</th><th>Size</th><th>Manifest</th><th>DEX</th><th>Native Libs</th><th>Engines</th></tr>
$rows</table></section>
<section><h2>Detected engines</h2><ul>$enginesHtml</ul></section>
<section><h2>Warnings</h2><ul>$warningsHtml</ul></section>
<p>Generated at ${escapeHtml(report.createdUtc)} (${report.durationSeconds}s)</p>
</body></html>"""
    }
}
