package com.codex.bugscanner

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.*
import android.content.ClipboardManager
import android.content.ClipData
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread
import kotlin.math.roundToInt

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("scanner_settings", MODE_PRIVATE) }
    private lateinit var root: LinearLayout
    private lateinit var targets: EditText
    private lateinit var output: TextView
    private lateinit var status: TextView
    private lateinit var scanButton: Button
    private val methods = linkedMapOf(
        "CF-SSH" to true,
        "SNI-SSH" to true,
        "WS" to true,
        "WS-ENH" to true,
        "WS-SSL" to true
    )
    private val executor = java.util.concurrent.Executors.newFixedThreadPool(12)

    private fun pref(key: String, default: String) = prefs.getString(key, default) ?: default
    private fun dp(v: Int) = (v * resources.displayMetrics.density).roundToInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = android.graphics.Color.rgb(12, 18, 32)
        window.navigationBarColor = android.graphics.Color.rgb(12, 18, 32)
        buildUi()
    }

    private fun buildUi() {
        val scroll = ScrollView(this)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(24))
            setBackgroundColor(android.graphics.Color.rgb(12, 18, 32))
        }
        scroll.addView(root)
        setContentView(scroll)

        root.addView(TextView(this).apply {
            text = "◉  BUGSCANNER PRO"
            textSize = 24f; setTextColor(0xFF22D3EE.toInt()); typeface = android.graphics.Typeface.DEFAULT_BOLD
        })
        root.addView(TextView(this).apply {
            text = "Network diagnostics • Authorized targets only"
            textSize = 12f; setTextColor(0xFF9CA3AF.toInt())
            setPadding(0, dp(4), 0, dp(6))
        })
        root.addView(TextView(this).apply {
            text = "CF: ${pref("ssh_domain", "d37bawnvqx75hf.cloudfront.net")}\\n" +
                "Bridge: ${pref("bridge", "sg-1.stunnel.cc")}  •  SNI: ${pref("sni", "sg-1.stunnel.cc")}\\n" +
                "Ports: ${pref("port", "80")} / ${pref("ssl_port", "443")}"
            textSize = 11f; setTextColor(0xFF94A3B8.toInt())
            setPadding(0, 0, 0, dp(14))
        })
        val settings = makeButton("⚙  Pengaturan") { showSettings() }
        root.addView(settings, fullWidth())
        root.addView(section("TARGET DOMAIN / IP (satu per baris)"))
        targets = EditText(this).apply {
            minLines = 5; gravity = Gravity.TOP; textSize = 14f
            hint = "example.com\n192.0.2.10"
            setHintTextColor(0xFF64748B.toInt()); setTextColor(0xFFE5E7EB.toInt())
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(0xFF1E293B.toInt())
        }
        targets.setText(pref("ssh_domain", "d37bawnvqx75hf.cloudfront.net"))
        root.addView(targets, fullWidth())
        root.addView(section("5 METODE • PEMERIKSAAN DIAGNOSTIK AMAN"))
        methods.forEach { (name, enabled) ->
            val cb = CheckBox(this).apply {
                text = name; isChecked = enabled; setTextColor(0xFFE5E7EB.toInt())
                buttonTintList = android.content.res.ColorStateList.valueOf(0xFF22D3EE.toInt())
                setOnCheckedChangeListener { _, checked -> methods[name] = checked }
            }
            root.addView(cb)
        }
        scanButton = makeButton("▶  MULAI SCAN") { startScan() }
        root.addView(scanButton, fullWidth())
        status = section("Status: siap")
        root.addView(status)
        output = TextView(this).apply {
            textSize = 13f; setTextColor(0xFFD1D5DB.toInt())
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(0xFF111C2E.toInt())
            text = "Hasil pemeriksaan akan tampil di sini.\nGunakan hanya pada domain/server yang kamu miliki atau punya izin untuk diuji."
        }
        root.addView(output, fullWidth())
        root.addView(makeButton("📋  Salin hasil aktif") { copyActiveResults() }, fullWidth())
        root.addView(makeButton("💾  Simpan hasil TXT") { saveResults() }, fullWidth())
    }

    private fun section(text: String) = TextView(this).apply {
        this.text = text; textSize = 13f; setTextColor(0xFF22D3EE.toInt())
        typeface = android.graphics.Typeface.DEFAULT_BOLD
        setPadding(0, dp(18), 0, dp(8))
    }

    private fun makeButton(label: String, action: () -> Unit) = Button(this).apply {
        text = label; setOnClickListener { action() }
    }
    private fun fullWidth() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(8) }

    private fun showSettings() {
        val fields = listOf(
            "ssh_domain" to "CF Host / target default", "bridge" to "Bridge Host (catatan konfigurasi)",
            "sni" to "SNI Hostname", "port" to "TCP Port", "ssl_port" to "TLS Port",
            "timeout" to "Timeout (detik)", "retry" to "Retry", "threads" to "Threads (maks 32)",
            "user_agent" to "User-Agent"
        )
        val defaults = mapOf(
            "ssh_domain" to "d37bawnvqx75hf.cloudfront.net",
            "bridge" to "sg-1.stunnel.cc",
            "sni" to "sg-1.stunnel.cc",
            "port" to "80",
            "ssl_port" to "443",
            "timeout" to "5",
            "retry" to "1",
            "threads" to "12",
            "user_agent" to "BugScannerPro/1.0"
        )
        val container = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0) }
        val inputs = mutableMapOf<String, EditText>()
        fields.forEach { (key, label) ->
            container.addView(TextView(this).apply { text = label; textSize = 12f })
            val e = EditText(this).apply { textSize = 14f; setSingleLine(true); setText(pref(key, defaults[key] ?: "")) }
            container.addView(e, fullWidth()); inputs[key] = e
        }
        val sc = ScrollView(this); sc.addView(container)
        AlertDialog.Builder(this).setTitle("Pengaturan koneksi").setView(sc)
            .setNegativeButton("Batal", null)
            .setPositiveButton("Simpan") { _, _ ->
                inputs.forEach { (key, value) -> prefs.edit().putString(key, value.text.toString().trim()).apply() }
                Toast.makeText(this, "Pengaturan tersimpan di perangkat", Toast.LENGTH_SHORT).show()
            }.show()
    }

    private data class ScanRow(
        val target: String,
        val method: String,
        val verdict: String,
        val rttMs: Long,
        val active: Boolean
    )

    private val resultRows = java.util.Collections.synchronizedList(mutableListOf<ScanRow>())

    private fun startScan() {
        val list = targets.text.toString().lines()
            .map { it.trim().substringBefore(",") }
            .filter { it.isNotBlank() }
            .distinct()
        val selected = methods.filterValues { it }.keys.toList()
        if (list.isEmpty() || selected.isEmpty()) {
            Toast.makeText(this, "Isi target dan pilih metode", Toast.LENGTH_SHORT).show()
            return
        }

        val port = pref("port", "80").toIntOrNull() ?: 80
        val tlsPort = pref("ssl_port", "443").toIntOrNull() ?: 443
        val timeout = ((pref("timeout", "5").toDoubleOrNull() ?: 5.0).coerceIn(1.0, 20.0) * 1000).toInt()
        val retries = (pref("retry", "1").toIntOrNull() ?: 1).coerceIn(1, 3)
        val threads = (pref("threads", "12").toIntOrNull() ?: 12).coerceIn(1, 32)
        val cfHost = pref("ssh_domain", "d37bawnvqx75hf.cloudfront.net")
        val bridge = pref("bridge", "sg-1.stunnel.cc")
        val sni = pref("sni", "sg-1.stunnel.cc").ifBlank { bridge }

        scanButton.isEnabled = false
        status.text = "Status: menjalankan ${list.size * selected.size} pemeriksaan…"
        output.text = ""
        resultRows.clear()

        val pool = java.util.concurrent.Executors.newFixedThreadPool(threads)
        val total = list.size * selected.size
        val done = java.util.concurrent.atomic.AtomicInteger(0)

        list.forEach { host ->
            selected.forEach { method ->
                pool.submit {
                    var verdict = "ERROR"
                    var latency = 0L
                    var lastError: String? = null
                    for (attempt in 0 until retries) {
                        val started = System.nanoTime()
                        val result = runCatching {
                            when (method) {
                                // These preserve the Python method names, but deliberately do not
                                // perform SSH negotiation or tunnel payload probing.
                                "CF-SSH" -> tcpCheck(host, port, timeout) +
                                    " • SSH handshake not tested"
                                "SNI-SSH" -> tlsCheck(host, tlsPort, timeout, sni) +
                                    " • SSH handshake not tested"
                                "WS" -> plainWsCheck(host, port, timeout, cfHost)
                                "WS-ENH" -> httpCheck(host, port, timeout, cfHost) +
                                    " • enhanced tunnel payload not tested"
                                "WS-SSL" -> wsCheck(host, tlsPort, timeout, sni, bridge)
                                else -> "SKIPPED"
                            }
                        }
                        latency = (System.nanoTime() - started) / 1_000_000
                        if (result.isSuccess) {
                            verdict = result.getOrThrow()
                            lastError = null
                            if (verdict.startsWith("ACTIVE")) break
                        } else {
                            lastError = result.exceptionOrNull()?.javaClass?.simpleName ?: "ERROR"
                            verdict = "ERROR:$lastError"
                        }
                    }
                    val active = verdict.startsWith("ACTIVE")
                    resultRows.add(ScanRow(host, method, verdict, latency, active))
                    val n = done.incrementAndGet()
                    runOnUiThread {
                        renderResults()
                        status.text = "Status: $n / $total selesai"
                        if (n == total) {
                            scanButton.isEnabled = true
                            val activeCount = resultRows.count { it.active }
                            status.text = "Selesai: $total pemeriksaan • ACTIVE diagnostik: $activeCount"
                            pool.shutdown()
                        }
                    }
                }
            }
        }
    }

    private fun tcpCheck(host: String, port: Int, timeout: Int): String {
        Socket().use { it.connect(InetSocketAddress(host, port), timeout) }
        return "ACTIVE TCP"
    }

    private fun tlsCheck(host: String, port: Int, timeout: Int, sni: String): String {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        factory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeout)
            (raw as SSLSocket).apply {
                soTimeout = timeout
                sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName(sni)) }
                startHandshake()
            }
        }
        return "ACTIVE TLS"
    }

    private fun httpCheck(host: String, port: Int, timeout: Int, hostHeader: String = host): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeout)
            socket.soTimeout = timeout
            val req = "GET / HTTP/1.1\r\nHost: $hostHeader\r\nUser-Agent: ${pref("user_agent", "BugScannerPro/1.0")}\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().write(req.toByteArray())
            socket.getOutputStream().flush()
            val statusLine = socket.getInputStream().bufferedReader().readLine() ?: return "NO RESPONSE"
            return classifyHttpStatus(statusLine)
        }
    }

    private fun wsCheck(host: String, port: Int, timeout: Int, sni: String, hostHeader: String = host): String {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        factory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeout)
            (raw as SSLSocket).apply {
                soTimeout = timeout
                sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName(sni)) }
                startHandshake()
                val key = android.util.Base64.encodeToString(ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }, android.util.Base64.NO_WRAP)
                val req = "GET / HTTP/1.1\r\nHost: $hostHeader\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n"
                outputStream.write(req.toByteArray()); outputStream.flush()
                val response = inputStream.bufferedReader().readLine() ?: return "NO RESPONSE"
                return if (response.contains(" 101 ")) "ACTIVE WS $response"
                else "WS NOT UPGRADED • ${classifyHttpStatus(response)}"
            }
        }
    }

    private fun plainWsCheck(host: String, port: Int, timeout: Int, hostHeader: String): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeout)
            socket.soTimeout = timeout
            val key = android.util.Base64.encodeToString(
                ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                android.util.Base64.NO_WRAP
            )
            val req = "GET / HTTP/1.1\r\nHost: $hostHeader\r\nUpgrade: websocket\r\n" +
                "Connection: Upgrade\r\nSec-WebSocket-Key: $key\r\n" +
                "Sec-WebSocket-Version: 13\r\nUser-Agent: ${pref("user_agent", "BugScannerPro/1.0")}\r\n\r\n"
            socket.getOutputStream().write(req.toByteArray())
            socket.getOutputStream().flush()
            val line = socket.getInputStream().bufferedReader().readLine() ?: return "NO RESPONSE"
            return if (line.contains(" 101 ")) "ACTIVE WS • $line"
            else "WS NOT UPGRADED • ${classifyHttpStatus(line)}"
        }
    }

    private fun classifyHttpStatus(line: String): String {
        val code = Regex("HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})").find(line)?.groupValues?.getOrNull(1)?.toIntOrNull()
        return when {
            code != null && code in 200..299 -> "HTTP RESPONSE • $line (server responds; not tunnel-active)"
            code in listOf(301, 302, 303, 307, 308) -> "HTTP REDIRECT • $line (not tunnel-active)"
            code == 421 -> "HTTP MISDIRECTED • $line (Host/SNI routing mismatch)"
            code != null && code in 400..499 -> "HTTP CLIENT ERROR • $line"
            code != null && code in 500..599 -> "HTTP SERVER ERROR • $line"
            else -> "HTTP RESPONSE • $line"
        }
    }

    private fun renderResults() {
        val rows = resultRows.toList()
        val activeRows = rows.filter { it.active }
        val domains = activeRows.groupBy { it.target }
        val out = SpannableStringBuilder()

        out.append("SUMMARY\n")
        out.append("Total pemeriksaan : ${rows.size}\n")
        out.append("ACTIVE diagnostik : ${activeRows.size}\n")
        out.append("Domain unik ACTIVE : ${domains.size}\n\n")
        out.append("PER METODE\n")
        methods.keys.forEach { method ->
            val hits = activeRows.count { it.method == method }
            val unique = activeRows.filter { it.method == method }.map { it.target }.distinct().size
            out.append("  $method : $hits probe ($unique domain)\n")
        }
        out.append("\nGROUP DOMAIN + METODE\n")
        val groups = domains.entries.groupBy { (_, entries) ->
            methods.keys.filter { m -> entries.any { it.method == m } }
        }
        groups.entries.sortedWith(
            Comparator<Map.Entry<List<String>, List<Map.Entry<String, List<ScanRow>>>>> { left, right ->
                val sizeOrder = right.key.size.compareTo(left.key.size)
                if (sizeOrder != 0) sizeOrder
                else {
                    val leftOrder = left.key.firstOrNull()?.let { methods.keys.indexOf(it) } ?: 999
                    val rightOrder = right.key.firstOrNull()?.let { methods.keys.indexOf(it) } ?: 999
                    leftOrder.compareTo(rightOrder)
                }
            }
        ).forEach { (methodSet, entries) ->
            out.append("\n── ${methodSet.joinToString(" + ")} (${entries.size}) ──\n")
            entries.map { it.key }.sorted().forEach { out.append("  $it\n") }
        }

        out.append("\nDETAIL HASIL\n")
        rows.sortedWith(compareBy<ScanRow> { it.target }.thenBy { methods.keys.indexOf(it.method) })
            .forEach { row ->
                val line = "${if (row.active) "🟢" else "⚪"} ${row.target} | ${row.method} | ${row.verdict} | ${row.rttMs}ms\n"
                val st = out.length
                out.append(line)
                out.setSpan(
                    ForegroundColorSpan(if (row.active) 0xFF4ADE80.toInt() else 0xFFD1D5DB.toInt()),
                    st, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }
        output.text = out
    }

    private fun copyActiveResults() {
        val active = resultRows.filter { it.active }
        if (active.isEmpty()) {
            Toast.makeText(this, "Belum ada hasil ACTIVE diagnostik", Toast.LENGTH_SHORT).show()
            return
        }
        val grouped = active.groupBy { it.target }
        val content = grouped.entries.joinToString("\n") { (host, rows) ->
            "$host\\t" + rows.joinToString("+") { it.method }
        }
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("BugScanner ACTIVE", content))
        Toast.makeText(this, "${grouped.size} domain ACTIVE disalin", Toast.LENGTH_SHORT).show()
    }

    private fun saveResults() {
        val rows = resultRows.toList()
        if (rows.isEmpty()) {
            Toast.makeText(this, "Belum ada hasil", Toast.LENGTH_SHORT).show()
            return
        }
        val active = rows.filter { it.active }
        val grouped = active.groupBy { it.target }
        val timestamp = System.currentTimeMillis()
        val prefix = "bugscanner-$timestamp"

        val fullTxt = buildString {
            appendLine("# ACTIVE only — ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date())}")
            appendLine("# CF=${pref("ssh_domain", "d37bawnvqx75hf.cloudfront.net")} bridge=${pref("bridge", "sg-1.stunnel.cc")} sni=${pref("sni", "sg-1.stunnel.cc")}")
            appendLine("# total ACTIVE=${active.size} / ${rows.size} checks")
            appendLine("# format: TARGET\\tMETHOD\\tVERDICT\\tRTT_ms")
            active.forEach { appendLine("${it.target}\\t${it.method}\\t${it.verdict}\\t${it.rttMs}") }
        }
        val csv = buildString {
            appendLine("target,method,verdict,rtt_ms,active")
            rows.forEach { r ->
                val fields = listOf(r.target, r.method, r.verdict, r.rttMs.toString(), r.active.toString())
                appendLine(fields.joinToString(",") { "\"" + it.replace("\"", "\"\"") + "\"" })
            }
        }
        val summary = buildString {
            appendLine("# ACTIVE — ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date())}")
            appendLine("# total ACTIVE=${active.size} / ${rows.size} checks")
            appendLine("# domain unik=${grouped.size}")
            appendLine("# SUMMARY per metode (successful diagnostic checks)")
            methods.keys.forEach { method ->
                val hits = active.count { it.method == method }
                val unique = active.filter { it.method == method }.map { it.target }.distinct().size
                if (hits > 0) appendLine("#   $method : $hits probe ($unique domain)")
            }
            val groups = grouped.entries.groupBy { (_, rs) ->
                methods.keys.filter { m -> rs.any { it.method == m } }
            }
            groups.entries.sortedWith(
                Comparator<Map.Entry<List<String>, List<Map.Entry<String, List<ScanRow>>>>> { left, right ->
                    val sizeOrder = right.key.size.compareTo(left.key.size)
                    if (sizeOrder != 0) sizeOrder
                    else {
                        val leftOrder = left.key.firstOrNull()?.let { methods.keys.indexOf(it) } ?: 999
                        val rightOrder = right.key.firstOrNull()?.let { methods.keys.indexOf(it) } ?: 999
                        leftOrder.compareTo(rightOrder)
                    }
                }
            ).forEach { (key, entries) ->
                appendLine()
                appendLine("# ── ${key.joinToString(" + ")} (${entries.size}) ──")
                entries.map { it.key }.sorted().forEach { appendLine(it) }
            }
        }
        val targetsTxt = grouped.keys.sorted().joinToString("\n", postfix = if (grouped.isEmpty()) "" else "\n")
        val mapTxt = buildString {
            appendLine("# domain\\tmethods")
            grouped.keys.sorted().forEach { host ->
                val names = methods.keys.filter { m -> grouped[host].orEmpty().any { it.method == m } }
                appendLine("$host\\t${names.joinToString("+")}")
            }
        }

        val files = linkedMapOf(
            "$prefix-active.txt" to fullTxt,
            "$prefix-active.csv" to csv,
            "$prefix-summary.txt" to summary,
            "$prefix-targets.txt" to targetsTxt,
            "$prefix-map.txt" to mapTxt
        )
        var saved = 0
        files.forEach { (name, content) ->
            val values = android.content.ContentValues().apply {
                put(android.provider.MediaStore.Downloads.DISPLAY_NAME, name)
                put(android.provider.MediaStore.Downloads.MIME_TYPE, if (name.endsWith(".csv")) "text/csv" else "text/plain")
                put(android.provider.MediaStore.Downloads.RELATIVE_PATH, android.os.Environment.DIRECTORY_DOWNLOADS)
            }
            val uri = contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            if (uri != null) {
                runCatching { contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray()) } }
                    .onSuccess { saved++ }
            }
        }
        Toast.makeText(this, "$saved/${files.size} file disimpan di Download", Toast.LENGTH_LONG).show()
    }

    override fun onDestroy() { super.onDestroy(); executor.shutdownNow() }
}
