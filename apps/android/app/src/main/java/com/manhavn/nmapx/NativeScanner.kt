package com.manhavn.nmapx

object NativeScanner {
    init {
        System.loadLibrary("nmapx_android")
    }

    external fun scanJson(target: String, ports: String): String
    external fun scanConfigured(targets: String, ports: String, timeoutMs: Int, concurrency: Int): String
    external fun startScan(configJson: String): Long
    external fun startCommandScan(commandLine: String): Long
    external fun pollScan(scanId: Long): String
    external fun cancelScan(scanId: Long): Boolean
    external fun freeScan(scanId: Long)
    external fun renderReport(
        reportJson: String,
        format: String,
        openOnly: Boolean,
        showReason: Boolean,
        showAll: Boolean,
    ): String
    external fun listScriptsJson(): String
    external fun capabilitiesJson(): String
    external fun previewCommand(configJson: String): String
}
