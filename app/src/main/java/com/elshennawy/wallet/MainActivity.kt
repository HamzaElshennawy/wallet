package com.elshennawy.wallet

import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.List
//import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Divider
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.elshennawy.wallet.nfc.NfcEmvReader
import com.elshennawy.wallet.ui.theme.WalletTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private var nfcAdapter: NfcAdapter? = null
    private var readerEnabled = false

    // ReaderCallback delegate
    private val readerCallback = NfcAdapter.ReaderCallback { tag: Tag? ->
        tag ?: return@ReaderCallback
        // heavy IO on background
        scope?.launch(Dispatchers.IO) {
            NfcEmvReader.processTag(tag, object : NfcEmvReader.EmvListener {
                override fun onRawApdu(direction: String, hex: String) {
                    // post to UI
                    scope?.launch(Dispatchers.Main) {
                        rawLog.add(0, "[${direction}] ${hex}")
                    }
                }

                override fun onParsed(fields: Map<String, String>) {
                    scope?.launch(Dispatchers.Main) {
                        parsedMap.clear()
                        parsedMap.putAll(fields)

                        // log which keys were parsed for debugging
                        rawLog.add(0, "[ParsedKeys] ${fields.keys.joinToString(",")}")

                        // try to extract unmasked PAN from common tags and add it to parsed map
                        val panPair = extractPanFromFields(fields)
                        if (panPair != null) {
                            val (pan, source) = panPair
                            parsedMap["PAN_unmasked"] = pan
                            parsedMap["PAN_source"] = source
                            rawLog.add(0, "[PAN source=$source] $pan")

                            // show immediate visible feedback and copy to clipboard
                            try {
                                android.widget.Toast.makeText(this@MainActivity, "PAN: $pan", android.widget.Toast.LENGTH_LONG).show()
                                val clipboard = getSystemService(android.content.ClipboardManager::class.java)
                                val clip = android.content.ClipData.newPlainText("PAN", pan)
                                clipboard.setPrimaryClip(clip)
                                rawLog.add(0, "[PAN copied to clipboard]")
                            } catch (_: Exception) {
                                // ignore UI failures
                            }
                        }

                        status.value = "Parsed"
                    }
                }

                override fun onError(message: String) {
                    scope?.launch(Dispatchers.Main) {
                        status.value = "Error: $message"
                    }
                }
            })
        }
    }

    // UI state holders
    private val rawLog = mutableStateListOf<String>()
    private val parsedMap = mutableStateMapOf<String, String>()
    private val status = mutableStateOf("Idle")

    // coroutine scope for background work
    private var scope: CoroutineScope? = null
    private var scopeJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        nfcAdapter = NfcAdapter.getDefaultAdapter(this)

        scopeJob = Job()
        scope = CoroutineScope(Dispatchers.Main + scopeJob!!)

        setContent {
            WalletTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    NfcReaderScreen(
                        modifier = Modifier.padding(innerPadding),
                        status = status.value,
                        rawLog = rawLog.toList(),
                        parsed = parsedMap.toMap(),
                        onStart = { enableReader() },
                        onStop = { disableReader() },
                        onClear = { rawLog.clear(); parsedMap.clear(); status.value = "Idle" }
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (readerEnabled) enableReader()
    }

    override fun onPause() {
        super.onPause()
        disableReader()
    }

    override fun onDestroy() {
        super.onDestroy()
        scopeJob?.cancel()
    }

    private fun enableReader() {
        if (nfcAdapter == null) {
            status.value = "NFC not available"
            return
        }
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        nfcAdapter?.enableReaderMode(this, readerCallback, flags, null)
        status.value = "Reader enabled"
        readerEnabled = true
    }

    private fun disableReader() {
        nfcAdapter?.disableReaderMode(this)
        status.value = "Reader disabled"
        readerEnabled = false
    }
}

// Helper: try to extract PAN from parsed EMV fields
// Returns Pair(pan, sourceTag) or null
private fun extractPanFromFields(fields: Map<String, String>): Pair<String, String>? {
    // direct keys
    fields["PAN"]?.let { if (it.isNotBlank()) return Pair(it, "PAN") }
    fields["PAN_from_57"]?.let { if (it.isNotBlank()) return Pair(it, "PAN_from_57") }

    // PAN_hex: hex bytes of BCD (e.g., value from 5A)
    fields["PAN_hex"]?.let { hex ->
        val cleaned = hex.replace("\\s".toRegex(), "")
        if (cleaned.length % 2 == 0 && cleaned.matches(Regex("[0-9A-Fa-f]+"))) {
            val sb = StringBuilder()
            var i = 0
            while (i < cleaned.length) {
                val byteStr = cleaned.substring(i, i + 2)
                val high = Character.digit(byteStr[0], 16)
                val low = Character.digit(byteStr[1], 16)
                if (high in 0..9) sb.append(high)
                if (low in 0..9) sb.append(low)
                i += 2
            }
            if (sb.isNotEmpty()) return Pair(sb.toString(), "PAN_hex")
        }
    }

    // try Track2 fields emitted by the reader
    val track2Candidates = listOf("Track2", "track2", "Track2Hex", "57")
    for (k in track2Candidates) {
        val track2 = fields[k]
        if (!track2.isNullOrBlank()) {
            // if contains '=' or 'D' treat as separator
            val sepIndex = track2.indexOfFirst { it == 'D' || it == '=' }
            if (sepIndex > 0) return Pair(track2.substring(0, sepIndex), k)

            // cleaned may be hex/BCD
            val cleaned = track2.replace("\\s".toRegex(), "")
            if (cleaned.length % 2 == 0 && cleaned.matches(Regex("[0-9A-Fa-f]+"))) {
                val sb = StringBuilder()
                var i = 0
                while (i < cleaned.length) {
                    val byteStr = cleaned.substring(i, i + 2)
                    val high = Character.digit(byteStr[0], 16)
                    val low = Character.digit(byteStr[1], 16)
                    if (high in 0..9) sb.append(high)
                    if (low in 0..9) sb.append(low)
                    i += 2
                }
                if (sb.isNotEmpty()) {
                    val sep = sb.indexOfFirst { it == 'D' || it == '=' }
                    if (sep > 0) return Pair(sb.substring(0, sep), k)
                    return Pair(sb.toString(), k)
                }
            }
        }
    }

    // Tag 5A is PAN in BCD/hex - sometimes reader uses '5A' key
    val tag5a = fields["5A"] ?: fields["5a"]
    if (!tag5a.isNullOrBlank()) {
        val cleaned = tag5a.replace("\\s".toRegex(), "")
        if (cleaned.length % 2 == 0 && cleaned.matches(Regex("[0-9A-Fa-f]+"))) {
            val sb = StringBuilder()
            var i = 0
            while (i < cleaned.length) {
                val byteStr = cleaned.substring(i, i + 2)
                val high = Character.digit(byteStr[0], 16)
                val low = Character.digit(byteStr[1], 16)
                if (high in 0..9) sb.append(high)
                if (low in 0..9) sb.append(low)
                i += 2
            }
            if (sb.isNotEmpty()) return Pair(sb.toString(), "5A")
        }
    }

    return null
}

@Composable
fun NfcReaderScreen(
    modifier: Modifier = Modifier,
    status: String,
    rawLog: List<String>,
    parsed: Map<String, String>,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onClear: () -> Unit
) {
    // local UI state for expandable hex dumps
    var showFci by remember { mutableStateOf(false) }
    var showSel by remember { mutableStateOf(false) }
    var showGpo by remember { mutableStateOf(false) }

    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(modifier = Modifier.padding(12.dp)) {
            // Top: status + actions
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text(text = "Status", fontWeight = FontWeight.SemiBold)
                    Text(text = status, color = MaterialTheme.colorScheme.primary)
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Button(onClick = onStart) { Text("Start") }
                    Spacer(modifier = Modifier.size(8.dp))
                    Button(onClick = onStop) { Text("Stop") }
                    Spacer(modifier = Modifier.size(8.dp))
                    Button(onClick = onClear) { Text("Clear") }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // PAN card (prominent)
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF1E88E5)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(text = "Card", color = Color.White, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(8.dp))
                    // Show unmasked PAN if available, otherwise show masked or placeholder
                    val panUnmasked = parsed["PAN_unmasked"]
                    val panMasked = parsed["PAN_masked"] ?: "—"
                    if (!panUnmasked.isNullOrBlank()) {
                        Text(text = panUnmasked, color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold)
                        Text(text = "(unmasked)", color = Color.White.copy(alpha = 0.9f))
                    } else {
                        Text(text = panMasked, color = Color.White, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                        Text(text = "(masked)", color = Color.White.copy(alpha = 0.9f))
                    }

                    parsed["PAN_source"]?.let { src ->
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(text = "Source: $src", color = Color.White.copy(alpha = 0.95f), fontSize = 12.sp)
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Parsed details card
            Card(shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(text = "Parsed fields", fontWeight = FontWeight.SemiBold)
                        IconButton(onClick = { /* noop for now */ }) { Icon(imageVector = Icons.AutoMirrored.Filled.List, contentDescription = "") }
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

                    if (parsed.isEmpty()) {
                        Text("(none)")
                    } else {
                        // Show certain important fields first
                        val specialKeys = listOf("AIDsFound", "ExpiryYYMM", "Track2", "Track2Hex", "PAN_hex", "FCI_hex", "SEL_hex", "GPO_hex")
                        specialKeys.forEach { k ->
                            parsed[k]?.let { v ->
                                Row(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(text = k, fontWeight = FontWeight.Medium)
                                    Text(text = if (v.length > 48) v.take(48) + "…" else v, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }

                        // Then show remaining keys
                        val remaining = parsed.keys.filter { it !in specialKeys }
                        remaining.sorted().forEach { k ->
                            parsed[k]?.let { v ->
                                Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(text = k)
                                    Text(text = v, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(8.dp))

                        // Expandable hex dumps
                        parsed["FCI_hex"]?.let { _ ->
                            Row(modifier = Modifier.fillMaxWidth().clickable { showFci = !showFci }.padding(6.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(text = "FCI (raw)", fontWeight = FontWeight.Medium)
                                Text(text = if (showFci) "Hide" else "Show", color = MaterialTheme.colorScheme.primary)
                            }
                            if (showFci) {
                                Text(parsed["FCI_hex"] ?: "", fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(6.dp))
                            }
                        }

                        parsed["SEL_hex"]?.let { _ ->
                            Row(modifier = Modifier.fillMaxWidth().clickable { showSel = !showSel }.padding(6.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(text = "Select (raw)", fontWeight = FontWeight.Medium)
                                Text(text = if (showSel) "Hide" else "Show", color = MaterialTheme.colorScheme.primary)
                            }
                            if (showSel) {
                                Text(parsed["SEL_hex"] ?: "", fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(6.dp))
                            }
                        }

                        parsed["GPO_hex"]?.let { _ ->
                            Row(modifier = Modifier.fillMaxWidth().clickable { showGpo = !showGpo }.padding(6.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(text = "GPO (raw)", fontWeight = FontWeight.Medium)
                                Text(text = if (showGpo) "Hide" else "Show", color = MaterialTheme.colorScheme.primary)
                            }
                            if (showGpo) {
                                Text(parsed["GPO_hex"] ?: "", fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(6.dp))
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Raw APDU log
            Card(shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxSize()) {
                Column(modifier = Modifier.padding(12.dp).fillMaxHeight()) {
                    Text(text = "Raw APDU log", fontWeight = FontWeight.SemiBold)
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

                    if (rawLog.isEmpty()) {
                        Text("(no log)")
                    } else {
                        LazyColumn(modifier = Modifier.fillMaxSize()) {
                            items(rawLog) { item ->
                                // each entry as monospace row
                                Row(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text(text = item, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                                }
                                HorizontalDivider(color = Color(0xFF2E2E2E), thickness = 0.5.dp)
                            }
                        }
                    }
                }
            }
        }
    }
}