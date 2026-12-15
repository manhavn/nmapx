package com.manhavn.nmapx

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun HistoryScreen(
    items: List<HistoryMeta>,
    onOpen: (HistoryMeta) -> Unit,
    onReuse: (HistoryMeta) -> Unit,
    onShare: (HistoryMeta) -> String?,
    onDelete: (HistoryMeta) -> Unit,
    onClearAll: () -> Unit,
) {
    val context = LocalContext.current
    if (items.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("No saved scan history", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Completed scans are automatically stored here for offline inspection and export.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Saved scans (${items.size})", style = MaterialTheme.typography.titleSmall)
            TextButton(onClick = onClearAll) { Text("Clear history") }
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(items, key = { it.id }) { item ->
                ElevatedCard(
                    onClick = { onOpen(item) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            item.args.ifBlank { "NmapX Scan" },
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 2,
                        )
                        Text(
                            "${item.hostsUp}/${item.hostsTotal} up • ${item.openPortsTotal} open • ${"%.2f".format(item.elapsedSecs)}s",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Text(
                            item.startTimeStr,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            TextButton(onClick = { onReuse(item) }) { Text("Reuse") }
                            TextButton(onClick = { onOpen(item) }) { Text("View") }
                            IconButton(onClick = {
                                val json = onShare(item)
                                if (json != null) {
                                    val intent = Intent(Intent.ACTION_SEND).apply {
                                        type = "application/json"
                                        putExtra(Intent.EXTRA_SUBJECT, "NmapX Scan Report")
                                        putExtra(Intent.EXTRA_TEXT, json)
                                    }
                                    context.startActivity(Intent.createChooser(intent, "Share NmapX JSON"))
                                }
                            }) {
                                Icon(Icons.Default.Share, contentDescription = "Share JSON")
                            }
                            IconButton(onClick = { onDelete(item) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Delete history item")
                            }
                        }
                    }
                }
            }
        }
    }
}
