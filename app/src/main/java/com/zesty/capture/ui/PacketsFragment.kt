// Kotlin, Android 8+, raw TCP/UDP packet capture screen (tcpdump-backed, unlimited pcap on disk)
package com.zesty.capture.ui

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.appcompat.app.AlertDialog
import com.zesty.capture.R
import com.zesty.capture.ZestyApp
import com.zesty.capture.decoder.GameProtocolDecoder
import com.zesty.capture.core.ExternalExport
import com.zesty.capture.core.PacketCapture
import com.zesty.capture.core.PacketCaptureStatus
import com.zesty.capture.core.Root
import com.zesty.capture.databinding.FragmentPacketsBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class PacketsFragment : Fragment() {
    private var _b: FragmentPacketsBinding? = null
    private val b get() = _b!!
    private val adapter = PacketAdapter { showPacketDialog(it) }
    private var lastFile: File? = null

    override fun onCreateView(i: LayoutInflater, c: ViewGroup?, s: Bundle?): View {
        _b = FragmentPacketsBinding.inflate(i, c, false); return b.root
    }

    override fun onViewCreated(v: View, s: Bundle?) {
        b.rvPackets.layoutManager = LinearLayoutManager(requireContext())
        b.rvPackets.adapter = adapter

        viewLifecycleOwner.lifecycleScope.launch {
            val ifaces = withContext(Dispatchers.IO) { PacketCapture.listInterfaces() }
            if (_b == null) return@launch
            b.spIface.adapter = ArrayAdapter(requireContext(), android.R.layout.simple_spinner_dropdown_item, ifaces)
        }

        b.btnSniff.setOnClickListener { toggle() }
        b.btnExportPcap.setOnClickListener { sharePcap() }
        b.btnToZesty.setOnClickListener { toExternal() }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { PacketCapture.status.collect { render(it) } }
                launch { PacketCapture.packets.collect { list ->
                    adapter.submit(list.asReversed())
                    b.tvEmptyPkt.visibility = if (list.isEmpty()) View.VISIBLE else View.GONE
                } }
            }
        }
    }

    private fun toggle() {
        if (PacketCapture.status.value is PacketCaptureStatus.Running) {
            viewLifecycleOwner.lifecycleScope.launch { withContext(Dispatchers.IO) { PacketCapture.stop() } }
            return
        }
        val iface = b.spIface.selectedItem as? String ?: "any"
        val filter = b.etBpf.text.toString().trim()
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(File(requireContext().filesDir, "pcaps"), "zesty_${stamp}.pcap")
        lastFile = file
        b.btnSniff.isEnabled = false
        viewLifecycleOwner.lifecycleScope.launch {
            val granted = withContext(Dispatchers.IO) { Root.isGranted() }
            if (!granted) { toast("Superuser permission required"); b.btnSniff.isEnabled = true; return@launch }
            val ok = withContext(Dispatchers.IO) { PacketCapture.start(file, iface, filter) }
            b.btnSniff.isEnabled = true
            if (!ok) toast("Could not start capture — see status line")
        }
    }

    private fun render(st: PacketCaptureStatus) {
        when (st) {
            is PacketCaptureStatus.Running -> {
                b.btnSniff.text = getString(R.string.stop_sniff)
                b.tvSniffStatus.text = "Sniffing ${st.iface} → ${st.file.name} — " +
                    "${PacketCapture.totalCaptured} packets captured, unlimited on disk"
            }
            is PacketCaptureStatus.Failed -> {
                b.btnSniff.text = getString(R.string.start_sniff)
                b.tvSniffStatus.text = "Failed: ${st.message}"
            }
            PacketCaptureStatus.Idle -> {
                b.btnSniff.text = getString(R.string.start_sniff)
                b.tvSniffStatus.text = lastFile?.let { "Stopped. ${PacketCapture.totalCaptured} packets in ${it.name}" } ?: ""
            }
        }
    }

    private fun sharePcap() {
        val f = PacketCapture.currentPcapFile() ?: lastFile
        if (f == null || !f.exists()) return toast("No capture file yet")
        val uri = androidx.core.content.FileProvider.getUriForFile(requireContext(), "${requireContext().packageName}.files", f)
        startActivity(android.content.Intent.createChooser(
            android.content.Intent(android.content.Intent.ACTION_SEND).setType("application/vnd.tcpdump.pcap")
                .putExtra(android.content.Intent.EXTRA_STREAM, uri)
                .addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION), "Export pcap"))
    }

    private fun toExternal() {
        val f = PacketCapture.currentPcapFile() ?: lastFile
        if (f == null || !f.exists()) return toast("No capture file yet")
        viewLifecycleOwner.lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                if (!Root.isGranted()) null else { ExternalExport.ensureBase(); ExternalExport.copyFile(f, "pcaps") }
            }
            toast(when { r == null -> "Superuser required"; r.ok -> "Copied to ${ExternalExport.pathFor("pcaps", f.name)}"; else -> "Copy failed: ${r.output.take(150)}" })
        }
    }

    private fun showPacketDialog(p: com.zesty.capture.model.Packet) {
        val ports = if (p.srcPort >= 0) "${p.srcPort} -> ${p.dstPort}" else "-"
        val header = buildString {
            appendLine("${p.proto}  ${p.srcIp} -> ${p.dstIp}  (ports $ports)")
            appendLine("len=${p.len}  flags/type=${p.flagsOrType}")
            appendLine()
            append(p.rawHex)
        }
        val b2 = androidx.appcompat.widget.AppCompatTextView(requireContext()).apply {
            text = header; setTextIsSelectable(true); setPadding(32, 24, 32, 24)
            typeface = android.graphics.Typeface.MONOSPACE; textSize = 11f
        }
        val scroll = android.widget.ScrollView(requireContext()).apply { addView(b2) }
        val dlg = AlertDialog.Builder(requireContext())
            .setTitle("Packet #${p.index}")
            .setView(scroll)
            .setPositiveButton("Copy hex") { _, _ -> copyToClipboard(p.rawHex) }
            .setNeutralButton("Close", null)
        if (p.proto == "UDP") dlg.setNegativeButton("Decode (TEA)") { _, _ -> decodeUdp(p) }
        dlg.show()
    }

    private fun decodeUdp(p: com.zesty.capture.model.Packet) {
        val prefs = (requireContext().applicationContext as ZestyApp).prefs
        val keyHex = prefs.udpKeyHex
        if (keyHex.length != 32) { toast("Set a 32-hex UDP key in the Decoder tab first"); return }
        val key = ByteArray(16) { ((Character.digit(keyHex[it * 2], 16) shl 4) + Character.digit(keyHex[it * 2 + 1], 16)).toByte() }
        // UDP payload starts after the IP header; rawHex is the full IP packet, so strip IHL (IPv4) or 40 bytes (IPv6) + 8-byte UDP header
        val raw = hexToBytes(p.rawHex)
        val version = (raw[0].toInt() and 0xff) shr 4
        val udpStart = if (version == 4) ((raw[0].toInt() and 0x0f) * 4) + 8 else 40 + 8
        if (udpStart >= raw.size) { toast("Packet too short to contain a UDP payload"); return }
        val payload = raw.copyOfRange(udpStart, raw.size)
        val result = GameProtocolDecoder.decodeUdpPacket(payload, GameProtocolDecoder.Session(key, prefs.udpMask))
        val text = buildString {
            if (!result.ok) { append("Not decoded: ${result.error}") }
            else {
                appendLine("cmd=${result.cmd} (${result.cmdName})  flags=${result.flags}  ${if (result.encrypted) "ENCRYPTED" else "PLAIN"}")
                appendLine("layout=${result.layout} (${result.type})  crc7=${if (result.crc7Ok) "OK" else "BAD"}")
                appendLine()
                append(result.protobuf?.toString(2) ?: "plain hex: ${result.plainHex}")
            }
        }
        val tv = androidx.appcompat.widget.AppCompatTextView(requireContext()).apply {
            this.text = text; setTextIsSelectable(true); setPadding(32, 24, 32, 24)
            typeface = android.graphics.Typeface.MONOSPACE; textSize = 11f
        }
        AlertDialog.Builder(requireContext()).setTitle("UDP decode")
            .setView(android.widget.ScrollView(requireContext()).apply { addView(tv) })
            .setPositiveButton("Copy") { _, _ -> copyToClipboard(text) }
            .setNegativeButton("Close", null).show()
    }

    private fun hexToBytes(h: String): ByteArray {
        val clean = h.trim()
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) out[i] = ((Character.digit(clean[i * 2], 16) shl 4) + Character.digit(clean[i * 2 + 1], 16)).toByte()
        return out
    }

    private fun copyToClipboard(s: String) {
        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        cm.setPrimaryClip(android.content.ClipData.newPlainText("zesty", s))
        toast("Copied")
    }

    private fun toast(s: String) = Toast.makeText(requireContext(), s, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() { super.onDestroyView(); _b = null }
}
