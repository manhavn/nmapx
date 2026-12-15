package com.manhavn.nmapx

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScannerScreen(
    config: UiScanConfig,
    onConfigChange: (UiScanConfig) -> Unit,
    commandMode: Boolean,
    onCommandModeChange: (Boolean) -> Unit,
    rawCommand: String,
    onRawCommandChange: (String) -> Unit,
    selectedProfileId: String?,
    onSelectProfile: (ScanProfile) -> Unit,
    isScanning: Boolean,
    progress: ProgressData?,
    scanError: String?,
    capabilities: CapabilitiesData?,
    onStartScan: () -> Unit,
    onCancelScan: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var showTimingSection by remember { mutableStateOf(false) }
    var showScriptsDnsSection by remember { mutableStateOf(false) }
    var copiedFeedback by remember { mutableStateOf(false) }

    val previewCmd = remember(config, commandMode, rawCommand) {
        if (commandMode) {
            rawCommand
        } else {
            runCatching { NativeScanner.previewCommand(config.toNativeJson()) }
                .getOrDefault("nmapx ${config.targetsText}")
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Profile preset chips
        Text("Scan Profiles", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SCAN_PROFILES.forEach { profile ->
                FilterChip(
                    selected = selectedProfileId == profile.id && !commandMode,
                    onClick = { onSelectProfile(profile) },
                    label = {
                        Column {
                            Text(profile.name, style = MaterialTheme.typography.labelLarge)
                            Text(profile.summary, style = MaterialTheme.typography.labelSmall)
                        }
                    },
                )
            }
        }

        // Guided Builder vs Nmap Command Line mode
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(
                selected = !commandMode,
                onClick = { onCommandModeChange(false) },
                label = { Text("Guided Builder") },
                modifier = Modifier.weight(1f),
            )
            FilterChip(
                selected = commandMode,
                onClick = {
                    if (!commandMode && rawCommand.isBlank()) {
                        onRawCommandChange(previewCmd)
                    }
                    onCommandModeChange(true)
                },
                label = { Text("Nmap CLI Mode") },
                modifier = Modifier.weight(1f),
            )
        }

        // Command preview / editor
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        if (commandMode) "Raw Nmap / NmapX Command" else "Live Command Preview",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(previewCmd))
                            copiedFeedback = true
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    ) {
                        Text(if (copiedFeedback) "Copied" else "Copy")
                    }
                }
                if (commandMode) {
                    OutlinedTextField(
                        value = rawCommand,
                        onValueChange = onRawCommandChange,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        placeholder = { Text("nmap -sT -sV -sC -T4 -p 22,80,443 192.168.1.0/24") },
                        minLines = 2,
                        maxLines = 4,
                    )
                } else {
                    SelectionContainer {
                        Text(
                            previewCmd,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        )
                    }
                }
            }
        }

        if (!commandMode) {
            // Targets & Excludes
            OutlinedTextField(
                value = config.targetsText,
                onValueChange = { onConfigChange(config.copy(targetsText = it)) },
                label = { Text("Targets (comma, space, newline, CIDR /24, range 1-50)") },
                placeholder = { Text("192.168.1.1, 10.0.0.0/24, example.com") },
                minLines = 2,
                maxLines = 4,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = config.excludeTargetsText,
                onValueChange = { onConfigChange(config.copy(excludeTargetsText = it)) },
                label = { Text("Exclude targets (--exclude, optional)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            // Scan techniques
            Text("Scan Technique", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            val rawCap = capabilities?.rawSockets == true
            val techOptions = listOf(
                Triple("tcp_connect", "TCP Connect (-sT)", true),
                Triple("udp", "UDP (-sU)", true),
                Triple("ping_only", "Ping Only (-sn)", true),
                Triple("list_only", "List (-sL)", true),
                Triple("tcp_syn", if (rawCap) "SYN (-sS)" else "SYN (-sS*)", rawCap),
                Triple("tcp_fin", if (rawCap) "FIN (-sF)" else "FIN (-sF*)", rawCap),
                Triple("tcp_null", if (rawCap) "NULL (-sN)" else "NULL (-sN*)", rawCap),
                Triple("tcp_xmas", if (rawCap) "Xmas (-sX)" else "Xmas (-sX*)", rawCap),
                Triple("tcp_ack", if (rawCap) "ACK (-sA)" else "ACK (-sA*)", rawCap),
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                techOptions.forEach { (id, label, _) ->
                    val selected = config.scanTypes.contains(id)
                    FilterChip(
                        selected = selected,
                        onClick = {
                            val next = when {
                                id == "ping_only" || id == "list_only" -> listOf(id)
                                selected && config.scanTypes.size > 1 -> config.scanTypes - id
                                !selected -> (config.scanTypes - "ping_only" - "list_only") + id
                                else -> config.scanTypes
                            }
                            onConfigChange(config.copy(scanTypes = next))
                        },
                        label = { Text(label) },
                    )
                }
            }
            if (!rawCap) {
                Text(
                    "* Raw socket scans require root; -sS automatically falls back to -sT on Android.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            // Port selection
            if (!config.scanTypes.contains("ping_only") && !config.scanTypes.contains("list_only")) {
                Text("Ports", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf(
                        "common" to "Common (22,80,443..)",
                        "top100" to "Top 100 (-F)",
                        "top1000" to "Top 1000",
                        "web" to "Web Ports",
                        "all" to "All 1-65535",
                        "custom" to "Custom",
                    ).forEach { (mode, label) ->
                        FilterChip(
                            selected = config.portMode == mode,
                            onClick = { onConfigChange(config.copy(portMode = mode)) },
                            label = { Text(label) },
                        )
                    }
                }
                if (config.portMode == "custom") {
                    OutlinedTextField(
                        value = config.customPorts,
                        onValueChange = { onConfigChange(config.copy(customPorts = it)) },
                        label = { Text("Port ranges (e.g. 22,80,443,8000-8100)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            // Detection & Discovery
            Text("Discovery & Detection", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                FilterChip(
                    selected = config.serviceDetection,
                    onClick = { onConfigChange(config.copy(serviceDetection = !config.serviceDetection)) },
                    label = { Text("Service/Ver (-sV)") },
                )
                FilterChip(
                    selected = config.defaultScripts,
                    onClick = { onConfigChange(config.copy(defaultScripts = !config.defaultScripts)) },
                    label = { Text("Default Scripts (-sC)") },
                )
                FilterChip(
                    selected = config.osDetection,
                    onClick = { onConfigChange(config.copy(osDetection = !config.osDetection)) },
                    label = { Text("OS Guess (-O)") },
                )
                FilterChip(
                    selected = config.traceroute,
                    onClick = { onConfigChange(config.copy(traceroute = !config.traceroute)) },
                    label = { Text("Traceroute") },
                )
                FilterChip(
                    selected = config.discoveryMode == "skip",
                    onClick = {
                        val next = if (config.discoveryMode == "skip") "default" else "skip"
                        onConfigChange(config.copy(discoveryMode = next))
                    },
                    label = { Text("Skip Ping (-Pn)") },
                )
                FilterChip(
                    selected = config.showReason,
                    onClick = { onConfigChange(config.copy(showReason = !config.showReason)) },
                    label = { Text("--reason") },
                )
                FilterChip(
                    selected = config.openOnly,
                    onClick = { onConfigChange(config.copy(openOnly = !config.openOnly)) },
                    label = { Text("--open") },
                )
            }

            // Expandable Timing & Performance
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "Timing & Performance (${config.timing})",
                            style = MaterialTheme.typography.titleSmall,
                        )
                        IconButton(onClick = { showTimingSection = !showTimingSection }) {
                            Icon(
                                if (showTimingSection) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                                contentDescription = "Toggle timing",
                            )
                        }
                    }
                    AnimatedVisibility(visible = showTimingSection) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "paranoid" to "T0",
                                    "sneaky" to "T1",
                                    "polite" to "T2",
                                    "normal" to "T3",
                                    "aggressive" to "T4",
                                    "insane" to "T5",
                                ).forEach { (id, label) ->
                                    FilterChip(
                                        selected = config.timing == id,
                                        onClick = { onConfigChange(config.copy(timing = id)) },
                                        label = { Text(label) },
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedTextField(
                                    value = config.timeoutMs,
                                    onValueChange = { onConfigChange(config.copy(timeoutMs = it)) },
                                    label = { Text("Timeout ms") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedTextField(
                                    value = config.concurrency,
                                    onValueChange = { onConfigChange(config.copy(concurrency = it)) },
                                    label = { Text("Concurrency") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedTextField(
                                    value = config.maxRate,
                                    onValueChange = { onConfigChange(config.copy(maxRate = it)) },
                                    label = { Text("Max rate/s") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedTextField(
                                    value = config.maxRetries,
                                    onValueChange = { onConfigChange(config.copy(maxRetries = it)) },
                                    label = { Text("Max retries") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }
            }

            // Expandable Scripts, DNS & Exclusions
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Scripts, DNS & Exclusions", style = MaterialTheme.typography.titleSmall)
                        IconButton(onClick = { showScriptsDnsSection = !showScriptsDnsSection }) {
                            Icon(
                                if (showScriptsDnsSection) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                                contentDescription = "Toggle scripts",
                            )
                        }
                    }
                    AnimatedVisibility(visible = showScriptsDnsSection) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = config.customScripts,
                                onValueChange = { onConfigChange(config.copy(customScripts = it)) },
                                label = { Text("--script (e.g. http-title,ssl-cert,vuln)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = config.excludePorts,
                                onValueChange = { onConfigChange(config.copy(excludePorts = it)) },
                                label = { Text("--exclude-ports (e.g. 25,445)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(
                                    "default" to "Auto rDNS",
                                    "never" to "No DNS (-n)",
                                    "always" to "All rDNS (-R)",
                                ).forEach { (id, label) ->
                                    FilterChip(
                                        selected = config.dnsMode == id,
                                        onClick = { onConfigChange(config.copy(dnsMode = id)) },
                                        label = { Text(label) },
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = config.dnsServersText,
                                onValueChange = { onConfigChange(config.copy(dnsServersText = it)) },
                                label = { Text("Custom DNS servers (e.g. 1.1.1.1,8.8.8.8)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
        }

        // Progress Card
        if (isScanning && progress != null) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(progress.phaseLabel, fontWeight = FontWeight.SemiBold)
                        Text("${progress.percent.toInt()}%")
                    }
                    LinearProgressIndicator(
                        progress = { (progress.percent / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "Hosts: ${progress.totalHosts} | Probes: ${progress.completedProbes}/${progress.totalProbes} | Open: ${progress.openPortsFound} | ${"%.1f".format(progress.elapsedSecs)}s",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    progress.currentTarget?.let {
                        Text(
                            "Current: $it",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        if (!scanError.isNullOrBlank()) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    scanError,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(12.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Text(
            "Only scan systems you own or have permission to test.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        // Start / Cancel action bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Button(
                onClick = onStartScan,
                enabled = !isScanning && (if (commandMode) rawCommand.isNotBlank() else config.targetsText.isNotBlank()),
                modifier = Modifier.weight(1f).height(50.dp),
            ) {
                Icon(Icons.Default.PlayArrow, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (isScanning) "Scanning..." else "Start Scan")
            }
            if (isScanning) {
                FilledTonalButton(
                    onClick = onCancelScan,
                    modifier = Modifier.height(50.dp),
                ) {
                    Icon(Icons.Default.Close, contentDescription = "Cancel")
                    Spacer(Modifier.width(4.dp))
                    Text("Cancel")
                }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}
