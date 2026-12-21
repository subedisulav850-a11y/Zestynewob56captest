// Kotlin, Android 8+, incremental reader for a pcap file being written concurrently by tcpdump
package com.zesty.capture.core

import com.zesty.capture.model.Packet
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapTailReader(private val file: File) {
    private var raf: RandomAccessFile? = null
    private var le = true
    private var linkType = -1
    private var headerRead = false
    private var index = 0L

    /** Linktypes we know how to strip down to the raw IP packet. */
    private fun l3Offset(lt: Int, data: ByteArray): Int? = when (lt) {
        101 -> 0                                                    // RAW: no L2 header
        1 -> if (data.size >= 14) 14 else null                      // Ethernet
        113 -> if (data.size >= 16) 16 else null                    // Linux "cooked" (SLL), used by tcpdump -i any
        else -> null
    }

    /** Reads every complete record available since the last call. Safe to call repeatedly while the file grows. */
    fun poll(onPacket: (Packet) -> Unit): Int {
        if (!file.exists()) return 0
        val r = raf ?: try { RandomAccessFile(file, "r") } catch (_: Exception) { return 0 }.also { raf = it }
        var n = 0
        try {
            if (!headerRead) {
                if (r.length() < 24) return 0
                val g = ByteArray(24); r.seek(0); if (r.read(g) != 24) return 0
                val magic = ByteBuffer.wrap(g, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
                le = when (magic) {
                    0xa1b2c3d4.toInt(), 0xa1b23c4d.toInt() -> true
                    else -> false // 0xd4c3b2a1 big-endian magic, or nanosecond variants handled the same way for our needs
                }
                val order = if (le) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
                linkType = ByteBuffer.wrap(g, 20, 4).order(order).int
                headerRead = true
            }
            val order = if (le) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
            var pos = r.filePointer
            while (true) {
                if (r.length() - pos < 16) break
                val rh = ByteArray(16); r.seek(pos); if (r.read(rh) != 16) break
                val bb = ByteBuffer.wrap(rh).order(order)
                val tsSec = bb.int.toLong() and 0xffffffffL
                val tsFrac = bb.int.toLong() and 0xffffffffL
                val capLen = bb.int
                val origLen = bb.int
                if (capLen < 0 || capLen > 262144) break
                if (r.length() - (pos + 16) < capLen) break // record not fully written yet
                val data = ByteArray(capLen); r.seek(pos + 16); if (r.read(data) != capLen) break
                pos += 16 + capLen

                val off = l3Offset(linkType, data)
                if (off != null && data.size >= off) {
                    val l3 = if (off == 0) data else data.copyOfRange(off, data.size)
                    val tsMs = tsSec * 1000 + tsFrac / 1000
                    PacketParser.parse(index, tsMs, l3, origLen)?.let { onPacket(it); n++ }
                }
                index++
            }
            r.seek(pos)
        } catch (_: Exception) { }
        return n
    }

    fun close() { try { raf?.close() } catch (_: Exception) {}; raf = null; headerRead = false }
}
