package com.manhavn.nmapx

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            NmapXTheme {
                NmapXApp()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NmapXApp() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val historyStore = remember { HistoryStore(context) }

    var activeTab by remember { mutableIntStateOf(0) } // 0=Scan, 1=Results, 2=History, 3=Explore
    var config by remember { mutableStateOf(UiScanConfig()) }
    var selectedProfileId by remember { mutableStateOf<String?>("quick") }
    var commandMode by remember { mutableStateOf(false) }
    var rawCommand by remember { mutableStateOf("nmapx -sT -sV -T4 -F 127.0.0.1") }

    var isScanning by remember { mutableStateOf(false) }
    var activeScanId by remember { mutableStateOf<Long?>(null) }
    var pollJob by remember { mutableStateOf<Job?>(null) }
    var progress by remember { mutableStateOf<ProgressData?>(null) }
    var scanError by remember { mutableStateOf<String?>(null) }
    var currentReport by remember { mutableStateOf<ScanReportData?>(null) }
    var historyItems by remember { mutableStateOf(historyStore.list()) }

    val scripts = remember {
        runCatching { parseScriptsList(NativeScanner.listScriptsJson()) }.getOrDefault(emptyList())
    }
    val capabilities = remember {
        runCatching { parseCapabilities(NativeScanner.capabilitiesJson()) }.getOrNull()
    }

    fun startScan() {
        if (isScanning) return
        scanError = null
        isScanning = true
        progress = ProgressData(phaseLabel = "Starting scan...")

        pollJob = scope.launch {
            val scanId = withContext(Dispatchers.IO) {
                if (commandMode) {
                    NativeScanner.startCommandScan(rawCommand.trim())
                } else {
                    NativeScanner.startScan(config.toNativeJson())
                }
            }
            if (scanId < 0) {
                scanError = "Failed to start native scan"
                isScanning = false
                return@launch
            }
            activeScanId = scanId

            try {
                while (true) {
                    val pollRaw = withContext(Dispatchers.IO) { NativeScanner.pollScan(scanId) }
                    val parsed = parsePollResponse(pollRaw)
                    progress = parsed.progress
                    when (parsed.status) {
                        "done" -> {
                            val rep = parsed.report
                            if (rep != null) {
                                currentReport = rep
                                withContext(Dispatchers.IO) { historyStore.save(rep) }
                                historyItems = withContext(Dispatchers.IO) { historyStore.list() }
                                activeTab = 1
                            }
                            break
                        }
                        "error" -> {
                            scanError = parsed.error ?: "Unknown scan error"
                            break
                        }
                    }
                    delay(200)
                }
            } finally {
                withContext(Dispatchers.IO) { NativeScanner.freeScan(scanId) }
                activeScanId = null
                isScanning = false
            }
        }
    }

    fun cancelScan() {
        val id = activeScanId ?: return
        scope.launch(Dispatchers.IO) {
            NativeScanner.cancelScan(id)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.ic_nmapx_logo),
                            contentDescription = "NmapX Logo",
                            modifier = Modifier.size(30.dp),
                        )
                        Text("NmapX")
                    }
                },
                actions = {
                    if (isScanning && progress != null) {
                        Text(
                            "${progress!!.percent.toInt()}%",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = activeTab == 0,
                    onClick = { activeTab = 0 },
                    icon = { Icon(Icons.Default.Build, contentDescription = "Scan") },
                    label = { Text("Scan") },
                )
                NavigationBarItem(
                    selected = activeTab == 1,
                    onClick = { activeTab = 1 },
                    icon = { Icon(Icons.AutoMirrored.Filled.List, contentDescription = "Results") },
                    label = { Text("Results") },
                )
                NavigationBarItem(
                    selected = activeTab == 2,
                    onClick = { activeTab = 2 },
                    icon = { Icon(Icons.Default.Refresh, contentDescription = "History") },
                    label = { Text("History") },
                )
                NavigationBarItem(
                    selected = activeTab == 3,
                    onClick = { activeTab = 3 },
                    icon = { Icon(Icons.Default.Info, contentDescription = "Explore") },
                    label = { Text("Explore") },
                )
            }
        },
    ) { innerPadding ->
        Box(Modifier.padding(innerPadding)) {
            when (activeTab) {
                0 -> ScannerScreen(
                    config = config,
                    onConfigChange = {
                        config = it
                        selectedProfileId = null
                    },
                    commandMode = commandMode,
                    onCommandModeChange = { commandMode = it },
                    rawCommand = rawCommand,
                    onRawCommandChange = { rawCommand = it },
                    selectedProfileId = selectedProfileId,
                    onSelectProfile = { profile ->
                        config = profile.apply(config)
                        selectedProfileId = profile.id
                        commandMode = false
                    },
                    isScanning = isScanning,
                    progress = progress,
                    scanError = scanError,
                    capabilities = capabilities,
                    onStartScan = { startScan() },
                    onCancelScan = { cancelScan() },
                )
                1 -> ResultsScreen(report = currentReport)
                2 -> HistoryScreen(
                    items = historyItems,
                    onOpen = { item ->
                        scope.launch {
                            val loaded = withContext(Dispatchers.IO) { historyStore.load(item.id) }
                            if (loaded != null) {
                                currentReport = loaded
                                activeTab = 1
                            }
                        }
                    },
                    onReuse = { item ->
                        if (item.args.isNotBlank()) {
                            rawCommand = item.args
                            commandMode = true
                            activeTab = 0
                        }
                    },
                    onShare = { item -> historyStore.load(item.id)?.rawJson },
                    onDelete = { item ->
                        scope.launch {
                            withContext(Dispatchers.IO) { historyStore.delete(item.id) }
                            historyItems = withContext(Dispatchers.IO) { historyStore.list() }
                        }
                    },
                    onClearAll = {
                        scope.launch {
                            withContext(Dispatchers.IO) { historyStore.clearAll() }
                            historyItems = emptyList()
                        }
                    },
                )
                3 -> ScriptsDocsScreen(
                    scripts = scripts,
                    capabilities = capabilities,
                    onUseScript = { scriptId ->
                        val existing = config.customScripts
                            .split(',')
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .toMutableSet()
                        existing.add(scriptId)
                        config = config.copy(customScripts = existing.joinToString(","))
                        commandMode = false
                        activeTab = 0
                    },
                )
            }
        }
    }
}
