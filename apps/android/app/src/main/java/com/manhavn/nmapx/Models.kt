package com.manhavn.nmapx

import org.json.JSONArray
import org.json.JSONObject

data class UiScanConfig(
    val targetsText: String = "127.0.0.1",
    val excludeTargetsText: String = "",
    val scanTypes: List<String> = listOf("tcp_connect"),
    val portMode: String = "top100", // top100, top1000, web, all, custom
    val customPorts: String = "22,80,443",
    val excludePorts: String = "",
    val discoveryMode: String = "default", // default, skip, custom
    val discIcmpEcho: Boolean = true,
    val discTcpSynPorts: String = "80,443",
    val discUdpPorts: String = "40125",
    val discArp: Boolean = true,
    val dnsMode: String = "default", // default, never, always
    val dnsServersText: String = "",
    val serviceDetection: Boolean = true,
    val versionIntensity: Int = 7,
    val defaultScripts: Boolean = false,
    val customScripts: String = "",
    val osDetection: Boolean = false,
    val traceroute: Boolean = false,
    val timing: String = "aggressive", // paranoid, sneaky, polite, normal, aggressive, insane
    val timeoutMs: String = "",
    val concurrency: String = "",
    val maxRate: String = "",
    val maxRetries: String = "",
    val scanDelayMs: String = "",
    val showReason: Boolean = true,
    val openOnly: Boolean = false,
    val randomizeHosts: Boolean = false,
    val randomizePorts: Boolean = true,
) {
    fun toNativeJson(): String {
        val obj = JSONObject()
        val targets = JSONArray()
        targetsText.split(',', ' ', '\n', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { targets.put(it) }
        obj.put("targets", targets)

        val excludes = JSONArray()
        excludeTargetsText.split(',', ' ', '\n', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { excludes.put(it) }
        obj.put("exclude_targets", excludes)

        val typesArr = JSONArray()
        scanTypes.forEach { typesArr.put(it) }
        obj.put("scan_types", typesArr)

        val tcpPorts = JSONArray()
        val udpPorts = JSONArray()
        when (portMode) {
            "top100" -> {
                // Leave empty? No, top100 is explicitly passed via command or standard top ports;
                // Wait: core defaults empty tcp_ports to top 1000. For top100, pass top100 via command or parse!
                // Let's keep a compact top-100 list in Profiles or use parse_nmap_command when portMode == top100.
                TOP_100_TCP_PORTS.forEach { tcpPorts.put(it) }
                if (scanTypes.contains("udp")) {
                    TOP_50_UDP_PORTS.forEach { udpPorts.put(it) }
                }
            }
            "top1000" -> {
                // Empty arrays trigger core top_tcp_ports(1000) and top_udp_ports(100)
            }
            "common" -> {
                listOf(22, 80, 443, 445, 3389).forEach {
                    tcpPorts.put(it)
                    if (scanTypes.contains("udp")) udpPorts.put(it)
                }
            }
            "web" -> {
                listOf(80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9090).forEach {
                    tcpPorts.put(it)
                }
            }
            "all" -> {
                for (p in 1..65535) tcpPorts.put(p)
            }
            "custom" -> {
                parseSimplePortRanges(customPorts).forEach {
                    tcpPorts.put(it)
                    if (scanTypes.contains("udp")) udpPorts.put(it)
                }
            }
        }
        obj.put("tcp_ports", tcpPorts)
        obj.put("udp_ports", udpPorts)

        val exPorts = JSONArray()
        if (excludePorts.isNotBlank()) {
            parseSimplePortRanges(excludePorts).forEach { exPorts.put(it) }
        }
        obj.put("exclude_ports", exPorts)

        val discObj = JSONObject()
        when (discoveryMode) {
            "skip" -> discObj.put("mode", "skip")
            "custom" -> {
                discObj.put("mode", "custom")
                discObj.put("icmp_echo", discIcmpEcho)
                discObj.put("icmp_timestamp", false)
                discObj.put("icmp_netmask", false)
                discObj.put("arp", discArp)
                val synArr = JSONArray()
                parseSimplePortRanges(discTcpSynPorts).forEach { synArr.put(it) }
                discObj.put("tcp_syn_ports", synArr)
                discObj.put("tcp_ack_ports", JSONArray())
                val udpArr = JSONArray()
                parseSimplePortRanges(discUdpPorts).forEach { udpArr.put(it) }
                discObj.put("udp_ports", udpArr)
            }
            else -> discObj.put("mode", "default")
        }
        obj.put("discovery", discObj)

        obj.put("dns_mode", dnsMode)
        val dnsArr = JSONArray()
        dnsServersText.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() }.forEach {
            dnsArr.put(it)
        }
        obj.put("dns_servers", dnsArr)

        obj.put("service_detection", serviceDetection)
        obj.put("version_intensity", versionIntensity.coerceIn(0, 9))
        obj.put("os_detection", osDetection)
        obj.put("osscan_guess", osDetection)
        obj.put("traceroute", traceroute)

        val scriptsArr = JSONArray()
        if (defaultScripts) scriptsArr.put("default")
        customScripts.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { scriptsArr.put(it) }
        obj.put("scripts", scriptsArr)

        obj.put("timing", timing)
        timeoutMs.toLongOrNull()?.takeIf { it > 0 }?.let { obj.put("timeout_ms", it) }
        concurrency.toIntOrNull()?.takeIf { it in 1..4096 }?.let { obj.put("concurrency", it) }
        maxRate.toIntOrNull()?.takeIf { it > 0 }?.let { obj.put("max_rate", it) }
        maxRetries.toIntOrNull()?.takeIf { it >= 0 }?.let { obj.put("max_retries", it) }
        scanDelayMs.toLongOrNull()?.takeIf { it >= 0 }?.let { obj.put("scan_delay_ms", it) }
        obj.put("show_reason", showReason)
        obj.put("open_only", openOnly)
        obj.put("randomize_hosts", randomizeHosts)
        obj.put("randomize_ports", randomizePorts)

        return obj.toString()
    }
}

fun parseSimplePortRanges(spec: String): List<Int> {
    val set = sortedSetOf<Int>()
    for (seg in spec.split(',')) {
        val s = seg.trim()
        if (s.isEmpty()) continue
        if (s.contains('-')) {
            val parts = s.split('-', limit = 2)
            val start = parts[0].trim().toIntOrNull() ?: continue
            val end = parts[1].trim().toIntOrNull() ?: continue
            if (start in 1..65535 && end in start..65535) {
                for (p in start..end) set.add(p)
            }
        } else {
            val p = s.toIntOrNull()
            if (p != null && p in 1..65535) set.add(p)
        }
    }
    return set.toList()
}

data class ProgressData(
    val phase: String = "initializing",
    val phaseLabel: String = "Initializing...",
    val totalHosts: Int = 0,
    val hostsDone: Int = 0,
    val totalProbes: Int = 0,
    val completedProbes: Int = 0,
    val openPortsFound: Int = 0,
    val percent: Float = 0f,
    val currentTarget: String? = null,
    val elapsedSecs: Double = 0.0,
)

data class ServiceData(
    val name: String,
    val product: String?,
    val version: String?,
    val extraInfo: String?,
    val tunnel: String?,
    val osType: String?,
    val confidence: Int,
    val banner: String?,
)

data class ScriptData(
    val id: String,
    val output: String,
)

data class PortData(
    val ip: String,
    val protocol: String,
    val port: Int,
    val state: String,
    val reason: String,
    val reasonTtl: Int?,
    val latencyMs: Long,
    val service: ServiceData?,
    val scripts: List<ScriptData>,
)

data class OsMatchData(
    val name: String,
    val family: String,
    val generation: String?,
    val accuracy: Int,
    val method: String,
)

data class TraceHopData(
    val ttl: Int,
    val ip: String?,
    val hostname: String?,
    val rttMs: Double?,
)

data class HostData(
    val ip: String,
    val hostname: String?,
    val ptrName: String?,
    val status: String,
    val statusReason: String,
    val latencyMs: Double?,
    val macAddress: String?,
    val ports: List<PortData>,
    val osMatches: List<OsMatchData>,
    val traceroute: List<TraceHopData>,
    val extraClosedPorts: Int,
    val extraFilteredPorts: Int,
)

data class ScanStatsData(
    val startedAtUnix: Long,
    val finishedAtUnix: Long,
    val elapsedSecs: Double,
    val hostsTotal: Int,
    val hostsUp: Int,
    val hostsDown: Int,
    val totalProbes: Int,
    val openPortsTotal: Int,
    val cancelled: Boolean,
)

data class ScanReportData(
    val rawJson: String,
    val scanner: String,
    val version: String,
    val args: String,
    val startTimeStr: String,
    val finishTimeStr: String,
    val hosts: List<HostData>,
    val stats: ScanStatsData,
    val warnings: List<String>,
)

data class PollResult(
    val status: String,
    val progress: ProgressData,
    val report: ScanReportData?,
    val error: String?,
)

data class ScriptMetaData(
    val id: String,
    val categories: List<String>,
    val description: String,
    val portsHint: String,
)

data class CapabilitiesData(
    val os: String,
    val arch: String,
    val isPrivileged: Boolean,
    val rawSockets: Boolean,
    val dgramIcmp: Boolean,
    val tcpConnect: Boolean,
    val udpScan: Boolean,
    val serviceDetection: Boolean,
    val tlsInspection: Boolean,
    val scriptEngine: Boolean,
    val osDetectionHeuristic: Boolean,
    val traceroute: Boolean,
    val arpCacheDiscovery: Boolean,
    val notes: List<String>,
)

data class HistoryMeta(
    val id: String,
    val timestamp: Long,
    val startTimeStr: String,
    val args: String,
    val hostsTotal: Int,
    val hostsUp: Int,
    val openPortsTotal: Int,
    val elapsedSecs: Double,
)

fun parseProgress(obj: JSONObject?): ProgressData {
    if (obj == null) return ProgressData()
    return ProgressData(
        phase = obj.optString("phase", "initializing"),
        phaseLabel = obj.optString("phase_label", "Scanning..."),
        totalHosts = obj.optInt("total_hosts", 0),
        hostsDone = obj.optInt("hosts_done", 0),
        totalProbes = obj.optInt("total_probes", 0),
        completedProbes = obj.optInt("completed_probes", 0),
        openPortsFound = obj.optInt("open_ports_found", 0),
        percent = obj.optDouble("percent", 0.0).toFloat(),
        currentTarget = obj.optString("current_target", "").ifBlank { null },
        elapsedSecs = obj.optDouble("elapsed_secs", 0.0),
    )
}

fun parseReport(obj: JSONObject): ScanReportData {
    val hostsArr = obj.optJSONArray("hosts") ?: JSONArray()
    val hosts = mutableListOf<HostData>()
    for (i in 0 until hostsArr.length()) {
        val h = hostsArr.getJSONObject(i)
        val portsArr = h.optJSONArray("ports") ?: JSONArray()
        val ports = mutableListOf<PortData>()
        for (j in 0 until portsArr.length()) {
            val p = portsArr.getJSONObject(j)
            val svcObj = p.optJSONObject("service")
            val svc = svcObj?.let {
                ServiceData(
                    name = it.optString("name", "unknown"),
                    product = it.optString("product", "").ifBlank { null },
                    version = it.optString("version", "").ifBlank { null },
                    extraInfo = it.optString("extra_info", "").ifBlank { null },
                    tunnel = it.optString("tunnel", "").ifBlank { null },
                    osType = it.optString("os_type", "").ifBlank { null },
                    confidence = it.optInt("confidence", 0),
                    banner = it.optString("banner", "").ifBlank { null },
                )
            }
            val scrArr = p.optJSONArray("scripts") ?: JSONArray()
            val scripts = mutableListOf<ScriptData>()
            for (k in 0 until scrArr.length()) {
                val s = scrArr.getJSONObject(k)
                scripts.add(ScriptData(s.optString("id"), s.optString("output")))
            }
            ports.add(
                PortData(
                    ip = p.optString("ip"),
                    protocol = p.optString("protocol", "tcp"),
                    port = p.optInt("port"),
                    state = p.optString("state", "unknown"),
                    reason = p.optString("reason", ""),
                    reasonTtl = if (p.has("reason_ttl") && !p.isNull("reason_ttl")) p.optInt("reason_ttl") else null,
                    latencyMs = p.optLong("latency_ms", 0L),
                    service = svc,
                    scripts = scripts,
                ),
            )
        }

        val osArr = h.optJSONArray("os_matches") ?: JSONArray()
        val osMatches = mutableListOf<OsMatchData>()
        for (j in 0 until osArr.length()) {
            val m = osArr.getJSONObject(j)
            osMatches.add(
                OsMatchData(
                    name = m.optString("name"),
                    family = m.optString("family"),
                    generation = m.optString("generation", "").ifBlank { null },
                    accuracy = m.optInt("accuracy"),
                    method = m.optString("method"),
                ),
            )
        }

        val trArr = h.optJSONArray("traceroute") ?: JSONArray()
        val trace = mutableListOf<TraceHopData>()
        for (j in 0 until trArr.length()) {
            val t = trArr.getJSONObject(j)
            trace.add(
                TraceHopData(
                    ttl = t.optInt("ttl"),
                    ip = t.optString("ip", "").ifBlank { null },
                    hostname = t.optString("hostname", "").ifBlank { null },
                    rttMs = if (t.has("rtt_ms") && !t.isNull("rtt_ms")) t.optDouble("rtt_ms") else null,
                ),
            )
        }

        hosts.add(
            HostData(
                ip = h.optString("ip"),
                hostname = h.optString("hostname", "").ifBlank { null },
                ptrName = h.optString("ptr_name", "").ifBlank { null },
                status = h.optString("status", "unknown"),
                statusReason = h.optString("status_reason", ""),
                latencyMs = if (h.has("latency_ms") && !h.isNull("latency_ms")) h.optDouble("latency_ms") else null,
                macAddress = h.optString("mac_address", "").ifBlank { null },
                ports = ports,
                osMatches = osMatches,
                traceroute = trace,
                extraClosedPorts = h.optInt("extra_closed_ports", 0),
                extraFilteredPorts = h.optInt("extra_filtered_ports", 0),
            ),
        )
    }

    val st = obj.getJSONObject("stats")
    val stats = ScanStatsData(
        startedAtUnix = st.optLong("started_at_unix", 0L),
        finishedAtUnix = st.optLong("finished_at_unix", 0L),
        elapsedSecs = st.optDouble("elapsed_secs", 0.0),
        hostsTotal = st.optInt("hosts_total", 0),
        hostsUp = st.optInt("hosts_up", 0),
        hostsDown = st.optInt("hosts_down", 0),
        totalProbes = st.optInt("total_probes", 0),
        openPortsTotal = st.optInt("open_ports_total", 0),
        cancelled = st.optBoolean("cancelled", false),
    )

    val warnArr = obj.optJSONArray("warnings") ?: JSONArray()
    val warnings = mutableListOf<String>()
    for (i in 0 until warnArr.length()) {
        warnings.add(warnArr.getString(i))
    }

    return ScanReportData(
        rawJson = obj.toString(),
        scanner = obj.optString("scanner", "NmapX"),
        version = obj.optString("version", "0.1.0"),
        args = obj.optString("args", ""),
        startTimeStr = obj.optString("start_time_str", ""),
        finishTimeStr = obj.optString("finish_time_str", ""),
        hosts = hosts,
        stats = stats,
        warnings = warnings,
    )
}

fun parsePollResponse(raw: String): PollResult {
    val obj = JSONObject(raw)
    if (obj.has("error") && !obj.has("status")) {
        return PollResult("error", ProgressData(), null, obj.optString("error"))
    }
    val status = obj.optString("status", "error")
    val progress = parseProgress(obj.optJSONObject("progress"))
    val report = obj.optJSONObject("report")?.let { parseReport(it) }
    val error = if (obj.has("error") && !obj.isNull("error")) obj.optString("error") else null
    return PollResult(status, progress, report, error)
}

fun parseScriptsList(raw: String): List<ScriptMetaData> {
    val arr = JSONArray(raw)
    val out = mutableListOf<ScriptMetaData>()
    for (i in 0 until arr.length()) {
        val o = arr.getJSONObject(i)
        val cats = o.optJSONArray("categories") ?: JSONArray()
        val catList = (0 until cats.length()).map { cats.getString(it) }
        out.add(
            ScriptMetaData(
                id = o.optString("id"),
                categories = catList,
                description = o.optString("description"),
                portsHint = o.optString("ports_hint"),
            ),
        )
    }
    return out
}

fun parseCapabilities(raw: String): CapabilitiesData {
    val o = JSONObject(raw)
    val notesArr = o.optJSONArray("notes") ?: JSONArray()
    val notes = (0 until notesArr.length()).map { notesArr.getString(it) }
    return CapabilitiesData(
        os = o.optString("os", "android"),
        arch = o.optString("arch", "arm64"),
        isPrivileged = o.optBoolean("is_privileged", false),
        rawSockets = o.optBoolean("raw_sockets", false),
        dgramIcmp = o.optBoolean("dgram_icmp", false),
        tcpConnect = o.optBoolean("tcp_connect", true),
        udpScan = o.optBoolean("udp_scan", true),
        serviceDetection = o.optBoolean("service_detection", true),
        tlsInspection = o.optBoolean("tls_inspection", true),
        scriptEngine = o.optBoolean("script_engine", true),
        osDetectionHeuristic = o.optBoolean("os_detection_heuristic", true),
        traceroute = o.optBoolean("traceroute", true),
        arpCacheDiscovery = o.optBoolean("arp_cache_discovery", true),
        notes = notes,
    )
}
