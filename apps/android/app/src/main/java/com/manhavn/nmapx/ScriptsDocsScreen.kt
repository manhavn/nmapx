package com.manhavn.nmapx

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScriptsDocsScreen(
    scripts: List<ScriptMetaData>,
    capabilities: CapabilitiesData?,
    onUseScript: (String) -> Unit,
) {
    var subTab by remember { mutableIntStateOf(0) } // 0=Scripts, 1=Capabilities, 2=Reference
    var query by remember { mutableStateOf("") }

    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = subTab) {
            Tab(selected = subTab == 0, onClick = { subTab = 0 }, text = { Text("Scripts (${scripts.size})") })
            Tab(selected = subTab == 1, onClick = { subTab = 1 }, text = { Text("Capabilities") })
            Tab(selected = subTab == 2, onClick = { subTab = 2 }, text = { Text("Reference") })
        }

        when (subTab) {
            0 -> {
                Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        label = { Text("Filter scripts by ID, category, or port") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    val filtered = remember(scripts, query) {
                        val q = query.trim().lowercase()
                        if (q.isEmpty()) scripts
                        else scripts.filter {
                            it.id.lowercase().contains(q) ||
                                it.categories.any { c -> c.lowercase().contains(q) } ||
                                it.description.lowercase().contains(q)
                        }
                    }
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(filtered, key = { it.id }) { s ->
                            ElevatedCard(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(
                                            s.id,
                                            style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
                                            fontWeight = FontWeight.Bold,
                                        )
                                        TextButton(
                                            onClick = { onUseScript(s.id) },
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                        ) {
                                            Text("Use in Scan")
                                        }
                                    }
                                    Text(s.description, style = MaterialTheme.typography.bodySmall)
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        s.categories.forEach { cat ->
                                            AssistChip(onClick = { query = cat }, label = { Text(cat) })
                                        }
                                    }
                                    Text(
                                        "Target ports: ${s.portsHint}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
            1 -> {
                Column(
                    Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (capabilities == null) {
                        Text("Loading device capabilities...")
                    } else {
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Device Environment", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                                CapRow("Platform", "${capabilities.os} / ${capabilities.arch}")
                                CapRow("Privileged (root)", capabilities.isPrivileged.toString())
                                CapRow("Raw Sockets (-sS/-sF/-sN/-sX/-sA)", capabilities.rawSockets.toString())
                                CapRow("Unprivileged DGRAM ICMP", capabilities.dgramIcmp.toString())
                                CapRow("TCP Connect (-sT)", capabilities.tcpConnect.toString())
                                CapRow("UDP Scan (-sU)", capabilities.udpScan.toString())
                                CapRow("Service/Version (-sV)", capabilities.serviceDetection.toString())
                                CapRow("TLS X.509 Inspection", capabilities.tlsInspection.toString())
                                CapRow("Script Engine (-sC)", capabilities.scriptEngine.toString())
                                CapRow("OS Heuristics (-O)", capabilities.osDetectionHeuristic.toString())
                                CapRow("Traceroute (IP_RECVERR)", capabilities.traceroute.toString())
                                CapRow("ARP Neighbor Discovery", capabilities.arpCacheDiscovery.toString())
                            }
                        }
                        if (capabilities.notes.isNotEmpty()) {
                            ElevatedCard(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text("Notes", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                    capabilities.notes.forEach { n ->
                                        Text("• $n", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            2 -> {
                Column(
                    Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    RefBlock(
                        "Supported Scan Techniques",
                        "-sT  TCP Connect\n-sU  UDP Scan\n-sn  Ping Scan (discovery only)\n-sL  List Scan (DNS/expand only)\n-sS  SYN Stealth (falls back to -sT if unprivileged)\n-sN / -sF / -sX / -sA / -sW / -sM  Raw TCP scans (root/CAP_NET_RAW)\n-sO  IP Protocol Scan (root/CAP_NET_RAW)",
                    )
                    RefBlock(
                        "Target & Port Expressions",
                        "CIDR: 192.168.1.0/24\nOctet ranges: 10.0.1,2.10-50\nPorts: -p 22,80,443,8000-8100 | -p- | -F | --top-ports 100\nMixed proto: -p T:80,443,U:53,161\nService names: -p http,https,ssh",
                    )
                    RefBlock(
                        "Detection, Discovery & Output",
                        "-sV  Service/version & TLS cert detection\n-sC  Default NSE scripts\n--script <id|cat|glob>\n-O   OS fingerprinting\n-A   Aggressive (-O -sV -sC --traceroute)\n-Pn  Skip host discovery\n-PE / -PS / -PA / -PU / -PR  Discovery probes\n-T0..-T5  Timing templates\nCLI output: -oN, -oX, -oG, -oJ/--json, -oA",
                    )
                    RefBlock(
                        "Desktop CLI Install",
                        "mise use -g github:manhavn/nmapx\nnmapx --help\nScan only networks you own or are explicitly authorized to assess.",
                    )
                }
            }
        }
    }
}

@Composable
private fun CapRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall)
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun RefBlock(title: String, body: String) {
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text(
                body,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
        }
    }
}
