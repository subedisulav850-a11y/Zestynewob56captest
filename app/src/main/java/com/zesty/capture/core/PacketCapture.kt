// Kotlin, Android 8+, root: drives tcpdump as the capture engine (real packets, not simulated) and tails its pcap file
package com.zesty.capture.core

import com.zesty.capture.model.Packet
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow

sealed class PacketCaptureStatus {
    object Idle : PacketCaptureStatus()
    data class Running(val iface: String, val file: File, val since: Long) : PacketCaptureStatus()
    data class Failed(val message: String) : PacketCaptureStatus()
}

object PacketCapture {
    val status = MutableStateFlow<PacketCaptureStatus>(PacketCaptureStatus.Idle)
    val packets = MutableStateFlow<List<Packet>>(emptyList())
    @Volatile var totalCaptured = 0L; private set
    @Volatile var totalBytes = 0L; private set

    private const val RING_MAX = 20_000 // in-memory list cap for the UI; the .pcap on disk is never truncated
    private var pid: String? = null
    private var reader: PcapTailReader? = null
    private var tailThread: Thread? = null
    @Volatile private var tailing = false
    @Volatile private var currentFile: File? = null

    private val CANDIDATE_PATHS = listOf(
        "tcpdump", "/system/bin/tcpdump", "/system/xbin/tcpdump",
        "/data/adb/magisk/busybox tcpdump", "/data/adb/modules/busybox-ndk/system/xbin/busybox tcpdump"
    )

    /** Finds a usable tcpdump invocation, or null with the reason none worked. */
    fun findTcpdump(): Pair<String?, String> {
        for (c in CANDIDATE_PATHS) {
            val r = Root.exec("$c --version 2>&1; echo RC=$?")
            if (r.output.contains("RC=0") || r.output.contains("tcpdump version")) return c to ""
        }
        return null to "No tcpdump binary found (checked PATH, /system/bin, /system/xbin, Magisk busybox). " +
            "Push a static arm64 tcpdump to /data/local/tmp/tcpdump, chmod 755, and it will be picked up via PATH " +
            "if /data/local/tmp is in su's PATH, or add its exact path to the candidate list."
    }

    fun listInterfaces(): List<String> {
        val r = Root.exec("ls /sys/class/net 2>/dev/null")
        return (listOf("any") + r.output.lines().map { it.trim() }.filter { it.isNotEmpty() }).distinct()
    }

    /** filter = optional raw BPF expression (e.g. "tcp or udp", "host 10.0.0.5"); empty = everything. */
    fun start(outFile: File, iface: String, filter: String): Boolean {
        if (status.value is PacketCaptureStatus.Running) return false
        val (bin, why) = findTcpdump()
        if (bin == null) { status.value = PacketCaptureStatus.Failed(why); return false }
        outFile.parentFile?.mkdirs()
        val bpf = if (filter.isBlank()) "" else " $filter"
        // snaplen 0 = full packet, -U flush each packet to disk immediately so the tail reader sees it promptly
        val cmd = "$bin -i ${Root.shQuote(iface)} -s 0 -U -n -w ${Root.shQuote(outFile.absolutePath)}$bpf >/dev/null 2>&1 & echo PID=$!"
        val r = Root.exec(cmd, timeoutSec = 10)
        val m = Regex("PID=(\\d+)").find(r.output)
        if (m == null) { status.value = PacketCaptureStatus.Failed("tcpdump did not start: ${r.output.take(300)}"); return false }
        pid = m.groupValues[1]
        currentFile = outFile
        totalCaptured = 0; totalBytes = 0; packets.value = emptyList()
        reader = PcapTailReader(outFile)
        status.value = PacketCaptureStatus.Running(iface, outFile, System.currentTimeMillis())
        startTailing()
        return true
    }

    private fun startTailing() {
        tailing = true
        tailThread = Thread({
            val buf = ArrayDeque<Packet>()
            while (tailing) {
                val got = reader?.poll { p ->
                    totalCaptured++; totalBytes += p.len
                    buf.addLast(p)
                    while (buf.size > RING_MAX) buf.removeFirst()
                } ?: 0
                if (got > 0) packets.value = buf.toList()
                Thread.sleep(400)
            }
        }, "zesty-pcap-tail").apply { isDaemon = true }
        tailThread!!.start()
    }

    fun stop() {
        val p = pid
        if (p != null) Root.exec("kill -INT $p 2>/dev/null", "sleep 1", "kill -9 $p 2>/dev/null; true")
        tailing = false
        tailThread?.join(1500)
        reader?.poll { }.also { } // final drain attempt after the process has flushed and exited
        reader?.close(); reader = null
        pid = null
        status.value = PacketCaptureStatus.Idle
    }

    fun currentPcapFile(): File? = currentFile
}
