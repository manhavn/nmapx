package com.manhavn.nmapx

data class ScanProfile(
    val id: String,
    val name: String,
    val summary: String,
    val apply: (UiScanConfig) -> UiScanConfig,
)

val TOP_100_TCP_PORTS = listOf(
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720,
    1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
    5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
    49153, 49154, 49155, 49156, 49157,
)

val TOP_50_UDP_PORTS = listOf(
    7, 9, 13, 17, 19, 37, 49, 53, 67, 68, 69, 88, 111, 123, 135, 137, 138, 161, 162, 177,
    427, 443, 445, 500, 514, 520, 546, 547, 623, 631, 1194, 1434, 1701, 1812, 1900, 2049,
    3478, 3702, 4500, 4789, 5000, 5060, 5353, 5355, 5683, 11211, 27015, 33434, 47808, 51820,
)

val SCAN_PROFILES: List<ScanProfile> = listOf(
    ScanProfile("quick", "Quick Scan", "-T4 -F") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "top100",
            serviceDetection = false,
            defaultScripts = false,
            osDetection = false,
            traceroute = false,
            timing = "aggressive",
            discoveryMode = "default",
        )
    },
    ScanProfile("quick_plus", "Quick Scan+", "-sV -T4 -O -F") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "top100",
            serviceDetection = true,
            defaultScripts = false,
            osDetection = true,
            traceroute = false,
            timing = "aggressive",
            discoveryMode = "default",
        )
    },
    ScanProfile("intense", "Intense Scan", "-T4 -A -v") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "top1000",
            serviceDetection = true,
            defaultScripts = true,
            osDetection = true,
            traceroute = true,
            timing = "aggressive",
            discoveryMode = "default",
        )
    },
    ScanProfile("intense_udp", "Intense + UDP", "-sT -sU -T4 -A") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect", "udp"),
            portMode = "top1000",
            serviceDetection = true,
            defaultScripts = true,
            osDetection = true,
            traceroute = true,
            timing = "aggressive",
            discoveryMode = "default",
        )
    },
    ScanProfile("intense_all", "All TCP Ports", "-p 1-65535 -T4 -A") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "all",
            serviceDetection = true,
            defaultScripts = true,
            osDetection = true,
            traceroute = false,
            timing = "aggressive",
            discoveryMode = "default",
        )
    },
    ScanProfile("ping", "Ping Sweep", "-sn") { cfg ->
        cfg.copy(
            scanTypes = listOf("ping_only"),
            serviceDetection = false,
            defaultScripts = false,
            osDetection = false,
            traceroute = false,
            discoveryMode = "default",
        )
    },
    ScanProfile("regular", "Regular Top-1000", "-sT -T3") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "top1000",
            serviceDetection = false,
            defaultScripts = false,
            osDetection = false,
            traceroute = false,
            timing = "normal",
            discoveryMode = "default",
        )
    },
    ScanProfile("web", "Web & TLS Audit", "http-*,ssl-* -sV") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "web",
            serviceDetection = true,
            defaultScripts = false,
            customScripts = "http-*,ssl-*",
            osDetection = false,
            traceroute = false,
            timing = "aggressive",
        )
    },
    ScanProfile("vuln", "Vuln & Default NSE", "--script vuln,default") { cfg ->
        cfg.copy(
            scanTypes = listOf("tcp_connect"),
            portMode = "top1000",
            serviceDetection = true,
            defaultScripts = true,
            customScripts = "vuln",
            osDetection = true,
            timing = "aggressive",
        )
    },
)
