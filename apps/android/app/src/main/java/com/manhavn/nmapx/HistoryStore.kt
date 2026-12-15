package com.manhavn.nmapx

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.util.UUID

class HistoryStore(context: Context) {
    private val dir = File(context.filesDir, "nmapx_history").apply { mkdirs() }

    fun save(report: ScanReportData): HistoryMeta {
        val id = "${report.stats.startedAtUnix}_${UUID.randomUUID().toString().take(8)}"
        val file = File(dir, "$id.json")
        file.writeText(report.rawJson)
        return HistoryMeta(
            id = id,
            timestamp = report.stats.startedAtUnix,
            startTimeStr = report.startTimeStr,
            args = report.args,
            hostsTotal = report.stats.hostsTotal,
            hostsUp = report.stats.hostsUp,
            openPortsTotal = report.stats.openPortsTotal,
            elapsedSecs = report.stats.elapsedSecs,
        )
    }

    fun list(): List<HistoryMeta> {
        val files = dir.listFiles { f -> f.extension == "json" } ?: return emptyList()
        return files
            .mapNotNull { file ->
                runCatching {
                    val obj = JSONObject(file.readText())
                    val st = obj.getJSONObject("stats")
                    HistoryMeta(
                        id = file.nameWithoutExtension,
                        timestamp = st.optLong("started_at_unix", file.lastModified() / 1000),
                        startTimeStr = obj.optString("start_time_str", ""),
                        args = obj.optString("args", ""),
                        hostsTotal = st.optInt("hosts_total", 0),
                        hostsUp = st.optInt("hosts_up", 0),
                        openPortsTotal = st.optInt("open_ports_total", 0),
                        elapsedSecs = st.optDouble("elapsed_secs", 0.0),
                    )
                }.getOrNull()
            }
            .sortedByDescending { it.timestamp }
    }

    fun load(id: String): ScanReportData? {
        val file = File(dir, "$id.json")
        if (!file.isFile) return null
        return runCatching { parseReport(JSONObject(file.readText())) }.getOrNull()
    }

    fun delete(id: String) {
        File(dir, "$id.json").delete()
    }

    fun clearAll() {
        dir.listFiles { f -> f.extension == "json" }?.forEach { it.delete() }
    }
}
