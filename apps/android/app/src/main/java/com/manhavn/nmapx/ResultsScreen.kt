package com.manhavn.nmapx

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun ResultsScreen(report: ScanReportData?) {
    if (report == null) {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("No scan results yet", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Run a scan from the Scan tab or open a saved scan from History.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var selectedFormat by remember { mutableIntStateOf(0) } // 0=Visual, 1=Normal, 2=JSON, 3=XML, 4=Grepable, 5=CSV
    var filterMode by remember { mutableStateOf("interesting") } // interesting, open, all
    var copiedNotice by remember { mutableStateOf(false) }

    val renderedText = remember(report.rawJson, selectedFormat, filterMode) {
        when (selectedFormat) {
            1 -> NativeScanner.renderReport(report.rawJson, "normal", filterMode == "open", true, filterMode == "all")
            2 -> NativeScanner.renderReport(report.rawJson, "json", false, true, true)
            3 -> NativeScanner.renderReport(report.rawJson, "xml", false, true, true)
            4 -> NativeScanner.renderReport(report.rawJson, "grepable", false, true, true)
            5 -> NativeScanner.renderReport(report.rawJson, "csv", filterMode == "open", true, filterMode == "all")
            else -> ""
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // KPI Summary Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            KpiChip("Hosts Up", "${report.stats.hostsUp}/${report.stats.hostsTotal}", Modifier.weight(1f))
            KpiChip("Open Ports", "${report.stats.openPortsTotal}", Modifier.weight(1f))
            KpiChip("Probes", "${report.stats.totalProbes}", Modifier.weight(1f))
            KpiChip("Time", "${"%.2f".format(report.stats.elapsedSecs)}s", Modifier.weight(1f))
        }

        if (report.warnings.isNotEmpty()) {
            Surface(
                color = MaterialTheme.colorScheme.tertiaryContainer,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                shape = MaterialTheme.shapes.small,
            ) {
                Row(Modifier.padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Default.Warning, contentDescription = null, modifier = Modifier.size(18.dp))
                    Text(report.warnings.joinToString("\n"), style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        // Format Tabs + Copy/Share
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf("Visual", "Nmap", "JSON", "XML", "Grep", "CSV").forEachIndexed { idx, title ->
                    FilterChip(
                        selected = selectedFormat == idx,
                        onClick = { selectedFormat = idx },
                        label = { Text(title) },
                    )
                }
            }
            TextButton(onClick = {
                val content = if (selectedFormat == 0) {
                    NativeScanner.renderReport(report.rawJson, "normal", false, true, false)
                } else {
                    renderedText
                }
                clipboard.setText(AnnotatedString(content))
                copiedNotice = true
            }) {
                Text(if (copiedNotice) "Copied" else "Copy")
            }
            IconButton(onClick = {
                val content = if (selectedFormat == 0) {
                    NativeScanner.renderReport(report.rawJson, "normal", false, true, false)
                } else {
                    renderedText
                }
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "NmapX Scan Report")
                    putExtra(Intent.EXTRA_TEXT, content)
                }
                context.startActivity(Intent.createChooser(intent, "Share scan report"))
            }) {
                Icon(Icons.Default.Share, contentDescription = "Share")
            }
        }

        if (selectedFormat == 0) {
            // Visual filter chips
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(
                    "interesting" to "Interesting",
                    "open" to "Open Only",
                    "all" to "All Hosts/Ports",
                ).forEach { (id, label) ->
                    FilterChip(
                        selected = filterMode == id,
                        onClick = { filterMode = id },
                        label = { Text(label) },
                    )
                }
            }

            val visibleHosts = remember(report, filterMode) {
                if (filterMode == "all") {
                    report.hosts
                } else {
                    report.hosts.filter { it.status == "up" || it.status == "unknown" }
                }
            }

            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 20.dp),
            ) {
                items(visibleHosts, key = { it.ip }) { host ->
                    HostCard(host, filterMode)
                }
            }
        } else {
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(12.dp),
            ) {
                SelectionContainer {
                    Text(
                        text = renderedText,
                        modifier = Modifier
                            .verticalScroll(rememberScrollState())
                            .horizontalScroll(rememberScrollState())
                            .padding(12.dp),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            }
        }
    }
}

@Composable
private fun KpiChip(label: String, value: String, modifier: Modifier = Modifier) {
    ElevatedCard(modifier = modifier) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(
                label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun HostCard(host: HostData, filterMode: String) {
    val visiblePorts = remember(host, filterMode) {
        host.ports.filter { p ->
            when (filterMode) {
                "open" -> p.state == "open"
                "all" -> true
                else -> p.state == "open" || p.state == "open|filtered" || p.state == "unfiltered" || host.ports.size <= 20
            }
        }
    }
    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    val hostTitle = listOfNotNull(host.hostname, host.ptrName).firstOrNull()
                    Text(
                        if (hostTitle != null) "$hostTitle (${host.ip})" else host.ip,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    val meta = buildList {
                        add("Status: ${host.status} (${host.statusReason})")
                        host.latencyMs?.let { add("${"%.1f".format(it)} ms") }
                        host.macAddress?.let { add("MAC: $it") }
                    }.joinToString(" • ")
                    Text(
                        meta,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (host.osMatches.isNotEmpty()) {
                val top = host.osMatches.first()
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        "OS: ${top.name} (${top.accuracy}% via ${top.method})",
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }

            if (host.extraClosedPorts > 0 || host.extraFilteredPorts > 0) {
                val hiddenClosed = (host.extraClosedPorts - visiblePorts.count { it.state == "closed" }).coerceAtLeast(0)
                val hiddenFiltered = (host.extraFilteredPorts - visiblePorts.count { it.state == "filtered" }).coerceAtLeast(0)
                if (hiddenClosed > 0 || hiddenFiltered > 0) {
                    Text(
                        "Hidden: $hiddenClosed closed, $hiddenFiltered filtered",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (visiblePorts.isNotEmpty()) {
                HorizontalDivider()
                visiblePorts.forEach { port ->
                    PortRow(port)
                }
            }

            if (host.traceroute.isNotEmpty()) {
                HorizontalDivider()
                Text("Traceroute (${host.traceroute.size} hops)", style = MaterialTheme.typography.labelLarge)
                host.traceroute.forEach { hop ->
                    val hopAddr = when {
                        hop.hostname != null && hop.ip != null -> "${hop.hostname} (${hop.ip})"
                        hop.ip != null -> hop.ip
                        else -> "* * *"
                    }
                    val rtt = hop.rttMs?.let { "${"%.2f".format(it)} ms" } ?: "..."
                    Text(
                        "${hop.ttl}. $hopAddr  ($rtt)",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            }
        }
    }
}

@Composable
private fun PortRow(port: PortData) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                "${port.port}/${port.protocol}",
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold),
                modifier = Modifier.width(86.dp),
            )
            Box(
                modifier = Modifier
                    .background(portStateColor(port.state).copy(alpha = 0.16f), MaterialTheme.shapes.small)
                    .padding(horizontal = 8.dp, vertical = 2.dp),
            ) {
                Text(
                    port.state,
                    color = portStateColor(port.state),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            Column(Modifier.weight(1f)) {
                val svcTitle = port.service?.let { svc ->
                    buildList {
                        add(svc.name)
                        svc.product?.let { add(it) }
                        svc.version?.let { add(it) }
                    }.joinToString(" ")
                } ?: ""
                if (svcTitle.isNotBlank()) {
                    Text(svcTitle, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                }
                Text(
                    "${port.reason} • ${port.latencyMs}ms",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        port.service?.extraInfo?.let {
            Text(
                "  Info: $it",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        port.scripts.forEach { sr ->
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth().padding(start = 12.dp),
            ) {
                Column(Modifier.padding(8.dp)) {
                    Text(
                        sr.id,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    SelectionContainer {
                        Text(
                            sr.output,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        )
                    }
                }
            }
        }
    }
}
