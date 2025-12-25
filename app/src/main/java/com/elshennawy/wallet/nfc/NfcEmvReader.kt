package com.elshennawy.wallet.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException

/**
 * Minimal EMV/NFC reader utilities.
 * Public entry: suspend fun processTag(tag: Tag, listener: EmvListener)
 */
object NfcEmvReader {

    interface EmvListener {
        fun onRawApdu(direction: String, hex: String)
        fun onParsed(fields: Map<String, String>)
        fun onError(message: String)
    }

    private fun toHex(bytes: ByteArray?): String {
        if (bytes == null) return ""
        val sb = StringBuilder()
        for (b in bytes) sb.append(String.format("%02X", b))
        return sb.toString()
    }

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length
        val data = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            data[i / 2] = ((Character.digit(hex[i], 16) shl 4) + Character.digit(hex[i + 1], 16)).toByte()
            i += 2
        }
        return data
    }

    // --- New helpers: BCD/Track2/PAN/Expiry decoders ---
    private fun bcdToDigitString(bytes: ByteArray): String {
        val sb = StringBuilder()
        for (b in bytes) {
            val hi = (b.toInt() and 0xF0) ushr 4
            val lo = (b.toInt() and 0x0F)
            if (hi <= 9) sb.append(('0'.code + hi).toChar())
            else if (hi == 0x0D) sb.append('D')
            else if (hi == 0x0F) { /* padding */ }
            else sb.append('?')
            if (lo <= 9) sb.append(('0'.code + lo).toChar())
            else if (lo == 0x0D) sb.append('D')
            else if (lo == 0x0F) { /* padding */ }
            else sb.append('?')
        }
        return sb.toString()
    }

    private fun decodeTrack2(track2Bytes: ByteArray): Triple<String, String?, String> {
        val track2 = bcdToDigitString(track2Bytes)
        val sepIndex = track2.indexOfAny(charArrayOf('D', '='))
        return if (sepIndex >= 0) {
            val pan = track2.substring(0, sepIndex)
            val rest = track2.substring(sepIndex + 1)
            val expiry = if (rest.length >= 4) rest.substring(0, 4) else null
            Triple(pan, expiry, track2)
        } else {
            Triple(track2, null, track2)
        }
    }

    private fun decodePANFrom5A(panBytes: ByteArray): String {
        // PAN in 5A is packed BCD; trim 'F' padding
        val sb = StringBuilder()
        for (b in panBytes) {
            val hi = (b.toInt() and 0xF0) ushr 4
            val lo = (b.toInt() and 0x0F)
            if (hi <= 9) sb.append(('0'.code + hi).toChar())
            if (lo <= 9) sb.append(('0'.code + lo).toChar())
        }
        // remove any trailing padding characters
        return sb.toString().trimEnd { it !in '0'..'9' }
    }

    private fun decodeExpiryFrom5F24(bytes: ByteArray): String? {
        // 5F24 is YYMM (two bytes) or BCD-encoded; convert to string
        val s = bcdToDigitString(bytes)
        return if (s.length >= 4) s.substring(0, 4) else null
    }

    private fun maskPan(pan: String): String {
        return if (pan.length <= 4) pan else "**** **** **** ${pan.takeLast(4)}"
    }

    private fun buildSelectByName(nameBytes: ByteArray): ByteArray {
        val header = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00)
        val lc = byteArrayOf(nameBytes.size.toByte())
        val le = byteArrayOf(0x00)
        return header + lc + nameBytes + le
    }

    private fun buildSelectByAid(aid: ByteArray): ByteArray = buildSelectByName(aid)

    private fun buildGpoEmpty(): ByteArray = hexToBytes("80A80000028300")

    // Build GPO with PDOL data (zeros). PDOL (tag 9F38) contains tag/length pairs; compute total required length.
    private fun pdolRequiredLength(pdol: ByteArray): Int {
        var i = 0
        var total = 0
        while (i < pdol.size) {
            // parse tag (1..3 bytes)
            val tag = pdol[i].toInt() and 0xFF
            i++
            if (tag and 0x1F == 0x1F) {
                // multi-byte tag
                while (i < pdol.size) {
                    val b = pdol[i].toInt() and 0xFF
                    i++
                    if (b and 0x80 != 0x80) break
                }
            }
            if (i >= pdol.size) break
            // next byte is length
            val lenByte = pdol[i].toInt() and 0xFF
            total += lenByte
            i++
        }
        return total
    }

    private fun buildGpoWithPdol(pdol: ByteArray): ByteArray {
        val required = pdolRequiredLength(pdol)
        // data = 83 <len> <pad bytes>
        val pdolData = ByteArray(required) { 0x00 }
        val lc = 2 + pdolData.size // 0x83 + len + pdolData
        // simple short Lc (assume <= 255)
        val header = byteArrayOf(0x80.toByte(), 0xA8.toByte(), 0x00, 0x00, lc.toByte())
        val body = byteArrayOf(0x83.toByte(), pdolData.size.toByte()) + pdolData
        val le = byteArrayOf(0x00)
        return header + body + le
    }

    private fun buildReadRecord(record: Int, sfi: Int): ByteArray {
        val p1 = record.toByte()
        val p2 = (((sfi shl 3) or 4) and 0xFF).toByte()
        return byteArrayOf(0x00, 0xB2.toByte(), p1, p2, 0x00)
    }

    private fun swBytes(response: ByteArray): Pair<ByteArray, ByteArray> {
        if (response.size >= 2) {
            val data = response.copyOf(response.size - 2)
            val sw = response.copyOfRange(response.size - 2, response.size)
            return Pair(data, sw)
        }
        return Pair(ByteArray(0), response)
    }

    private fun parseTlv(bytes: ByteArray): Map<Int, ByteArray> {
        val map = mutableMapOf<Int, ByteArray>()
        var i = 0
        while (i < bytes.size) {
            // parse tag
            var tag = bytes[i].toInt() and 0xFF
            i++
            if (tag and 0x1F == 0x1F) {
                // multi-byte tag
                var t = tag
                do {
                    val b = bytes[i].toInt() and 0xFF
                    t = (t shl 8) or b
                    tag = t
                    i++
                } while (bytes[i - 1].toInt() and 0x80 == 0x80)
            }
            if (i >= bytes.size) break
            // parse length
            var len = bytes[i].toInt() and 0xFF
            i++
            if (len and 0x80 != 0) {
                val numBytes = len and 0x7F
                len = 0
                repeat(numBytes) {
                    len = (len shl 8) + (bytes[i].toInt() and 0xFF)
                    i++
                }
            }
            if (i + len > bytes.size) break
            val value = bytes.copyOfRange(i, i + len)
            i += len
            map[tag] = value
        }
        return map
    }

    private fun parseAidsFromFci(fciData: ByteArray): List<ByteArray> {
        // Improved: parse TLV and search recursively for 0x4F tags
        val aids = mutableListOf<ByteArray>()
        try {
            val tlv = parseTlv(fciData)
            // Search directly for 0x4F
            tlv[0x4F]?.let { aids.add(it) }
            // If FCI template (6F) or FCI Proprietary Template (A5) present, search inside
            listOf(0x6F, 0xA5, 0x70, 0x77).forEach { containerTag ->
                tlv[containerTag]?.let { inner ->
                    val innerMap = parseTlv(inner)
                    innerMap[0x4F]?.let { aids.add(it) }
                    // some AIDs appear under 'BF0C' (Application template)
                    innerMap[0xBF0C]?.let { bf ->
                        val bfMap = parseTlv(bf)
                        bfMap[0x4F]?.let { aids.add(it) }
                    }
                }
            }
            // As a fallback, scan the raw bytes for 0x4F length value occurrences (old code)
            if (aids.isEmpty()) {
                var i = 0
                while (i + 2 < fciData.size) {
                    if (fciData[i].toInt() and 0xFF == 0x4F) {
                        val len = fciData[i + 1].toInt() and 0xFF
                        if (i + 2 + len <= fciData.size) {
                            aids.add(fciData.copyOfRange(i + 2, i + 2 + len))
                        }
                        i += 2 + len
                    } else i++
                }
            }
        } catch (_: Exception) {
            // fallback naive scan
            var i = 0
            while (i + 2 < fciData.size) {
                if (fciData[i].toInt() and 0xFF == 0x4F) {
                    val len = fciData[i + 1].toInt() and 0xFF
                    if (i + 2 + len <= fciData.size) {
                        aids.add(fciData.copyOfRange(i + 2, i + 2 + len))
                    }
                    i += 2 + len
                } else i++
            }
        }
        return aids
    }

    // Extract AFL from GPO response bytes; handles TLV-wrapped (77), primitive 80 (AIP|AFL) and fallback to selData
    private fun extractAflFromGpo(gpoData: ByteArray, selData: ByteArray?): ByteArray? {
        if (gpoData.isEmpty()) return null
        try {
            val tlv = parseTlv(gpoData)
            // AFL tag 0x94 may be present directly
            tlv[0x94]?.let { return it }
            // If response contains template 0x77, parse inner
            tlv[0x77]?.let { inner ->
                val innerMap = parseTlv(inner)
                innerMap[0x94]?.let { return it }
            }
            // If response is primitive 0x80 (AIP(2) + AFL(variable)), tlv[0x80] will be present
            tlv[0x80]?.let { value ->
                if (value.size > 2) return value.copyOfRange(2, value.size)
            }
            // fallback: if gpoData starts with 0x80 and not parsed, interpret raw
            if (gpoData[0].toInt() and 0xFF == 0x80 && gpoData.size > 2) {
                // skip length byte(s)
                var off = 1
                var len = gpoData[1].toInt() and 0xFF
                if (len and 0x80 != 0) {
                    val num = len and 0x7F
                    // compute total length bytes
                    off = 2 + num
                } else off = 2
                if (off < gpoData.size) return gpoData.copyOfRange(off, gpoData.size)
            }
        } catch (_: Exception) {
        }
        // last resort: try selData TLV for 94
        selData?.let {
            try {
                val selMap = parseTlv(it)
                selMap[0x94]?.let { return it }
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun findTlvValue(bytes: ByteArray, searchTag: Int): ByteArray? {
        try {
            val top = parseTlv(bytes)
            top[searchTag]?.let { return it }
            // search nested
            for ((_, v) in top) {
                // if value looks like TLV (starts with tag/length), try parse recursively
                if (v.isNotEmpty()) {
                    val nested = findTlvValue(v, searchTag)
                    if (nested != null) return nested
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    suspend fun processTag(tag: Tag, listener: EmvListener) {
        withContext(Dispatchers.IO) {
            var iso: IsoDep? = null
            try {
                iso = IsoDep.get(tag)
                if (iso == null) {
                    listener.onError("IsoDep not supported by this tag")
                    return@withContext
                }
                iso.connect()
                iso.timeout = 5000

                // 1) SELECT PPSE
                val ppse = "325041592E5359532E4444463031" // "2PAY.SYS.DDF01"
                val selectPpse = hexToBytes("00A404000E") + hexToBytes(ppse) + byteArrayOf(0x00)
                listener.onRawApdu("C->T", toHex(selectPpse))
                var resp = iso.transceive(selectPpse)
                listener.onRawApdu("T->C", toHex(resp))
                // log SW1SW2 for debugging
                val (fciData, sw1sw2) = swBytes(resp)
                listener.onRawApdu("SW", toHex(sw1sw2))
                // if SW not 9000, still try

                // parse AIDs from FCI
                val aids = parseAidsFromFci(fciData).toMutableList()
                // fallback: common VISA AID
                if (aids.isEmpty()) {
                    aids.add(hexToBytes("A0000000031010")) // VISA AID
                }

                val parsed = mutableMapOf<String, String>()
                parsed["AIDsFound"] = aids.joinToString(",") { toHex(it) }
                // expose raw FCI bytes for debugging
                parsed["FCI_hex"] = toHex(fciData)

                // Try to find PAN/Track2 already present in FCI
                findTlvValue(fciData, 0x57)?.let { track2Bytes ->
                    val (panFrom57, expiryFrom57, track2Readable) = decodeTrack2(track2Bytes)
                    if (panFrom57.isNotEmpty()) {
                        parsed["PAN_from_57"] = panFrom57
                        parsed["PAN_masked"] = maskPan(panFrom57)
                    }
                    if (!expiryFrom57.isNullOrEmpty()) parsed["ExpiryYYMM"] = expiryFrom57
                    parsed["Track2"] = track2Readable
                    parsed["Track2Hex"] = toHex(track2Bytes)
                }
                findTlvValue(fciData, 0x5A)?.let { panBytes ->
                    val pan = decodePANFrom5A(panBytes)
                    parsed["PAN_hex"] = toHex(panBytes)
                    parsed["PAN"] = pan
                    parsed["PAN_masked"] = maskPan(pan)
                }

                listener.onParsed(parsed.toMap())

                // Try each AID
                var foundTrack2: String? = null
                var foundPan: String? = null
                var foundExpiry: String? = null

                for (aid in aids) {
                    // SELECT AID
                    val selAid = buildSelectByAid(aid)
                    listener.onRawApdu("C->T", toHex(selAid))
                    resp = iso.transceive(selAid)
                    listener.onRawApdu("T->C", toHex(resp))
                    // log SW
                    val (selData, selSw) = swBytes(resp)
                    listener.onRawApdu("SW", toHex(selSw))
                    // expose SEL (select) raw bytes
                    parsed["SEL_hex"] = toHex(selData)

                    // check selData for PAN/Track2 (some cards include data here)
                    findTlvValue(selData, 0x57)?.let { track2Bytes ->
                        val (panFrom57, expiryFrom57, track2Readable) = decodeTrack2(track2Bytes)
                        if (panFrom57.isNotEmpty()) {
                            parsed["PAN_from_57"] = panFrom57
                            parsed["PAN_masked"] = maskPan(panFrom57)
                            foundPan = panFrom57
                        }
                        if (!expiryFrom57.isNullOrEmpty()) parsed["ExpiryYYMM"] = expiryFrom57
                        parsed["Track2"] = track2Readable
                        parsed["Track2Hex"] = toHex(track2Bytes)
                    }
                    findTlvValue(selData, 0x5A)?.let { panBytes ->
                        val pan = decodePANFrom5A(panBytes)
                        parsed["PAN_hex"] = toHex(panBytes)
                        parsed["PAN"] = pan
                        parsed["PAN_masked"] = maskPan(pan)
                        foundPan = pan
                    }

                    val (gpoDataBytes, gpoSwBytes) = swBytes(resp)
                    listener.onRawApdu("SW", toHex(gpoSwBytes))
                    var gpoData = gpoDataBytes
                    val gpoSw = gpoSwBytes
                     // expose GPO raw bytes
                     parsed["GPO_hex"] = toHex(gpoData)

                     // check gpoData for PAN/Track2
                     findTlvValue(gpoData, 0x57)?.let { track2Bytes ->
                         val (panFrom57, expiryFrom57, track2Readable) = decodeTrack2(track2Bytes)
                         if (panFrom57.isNotEmpty()) {
                             parsed["PAN_from_57"] = panFrom57
                             parsed["PAN_masked"] = maskPan(panFrom57)
                             foundPan = panFrom57
                         }
                         if (!expiryFrom57.isNullOrEmpty()) parsed["ExpiryYYMM"] = expiryFrom57
                         parsed["Track2"] = track2Readable
                         parsed["Track2Hex"] = toHex(track2Bytes)
                     }
                     findTlvValue(gpoData, 0x5A)?.let { panBytes ->
                         val pan = decodePANFrom5A(panBytes)
                         parsed["PAN_hex"] = toHex(panBytes)
                         parsed["PAN"] = pan
                         parsed["PAN_masked"] = maskPan(pan)
                         foundPan = pan
                     }

                     // parse AFL (tag 94) from GPO response
                     val aflToUse = extractAflFromGpo(gpoData, selData)
                      if (aflToUse == null) {
                         // if AFL missing, continue to next AID but we've already tried selData/gpoData for PAN
                         continue
                     }

                     // AFL is sequence of 4-byte entries
                     var idx = 0
                     while (idx + 4 <= aflToUse.size) {
                         val sfiAnd = aflToUse[idx].toInt() and 0xFF
                         val sfi = (sfiAnd shr 3) and 0x1F
                         val firstRec = aflToUse[idx + 1].toInt() and 0xFF
                         val lastRec = aflToUse[idx + 2].toInt() and 0xFF
                         // val num = aflToUse[idx + 3]
                         idx += 4

                         for (rec in firstRec..lastRec) {
                             val read = buildReadRecord(rec, sfi)
                             listener.onRawApdu("C->T", toHex(read))
                             try {
                                 resp = iso.transceive(read)
                             } catch (e: IOException) {
                                 listener.onError("Read record IO error: ${e.message}")
                                 continue
                             }
                             listener.onRawApdu("T->C", toHex(resp))
                             val (recData, recSw) = swBytes(resp)
                             listener.onRawApdu("SW", toHex(recSw))

                             // --- Use recursive TLV search so nested templates are handled ---
                             val track2Bytes = findTlvValue(recData, 0x57)
                             if (track2Bytes != null) {
                                  // store raw hex
                                 val track2Hex = toHex(track2Bytes)
                                 parsed["Track2Hex"] = track2Hex
                                 // decode BCD-packed track2
                                 val (panFrom57, expiryFrom57, track2Readable) = decodeTrack2(track2Bytes)
                                 if (panFrom57.isNotEmpty()) {
                                     parsed["PAN_from_57"] = panFrom57
                                     parsed["PAN_masked"] = maskPan(panFrom57)
                                     foundPan = panFrom57
                                 }
                                 if (!expiryFrom57.isNullOrEmpty()) parsed["ExpiryYYMM"] = expiryFrom57
                                 parsed["Track2"] = track2Readable
                                 foundTrack2 = track2Hex
                             }

                             // PAN (5A) - search recursively
                             findTlvValue(recData, 0x5A)?.let { panBytes ->
                                 val pan = decodePANFrom5A(panBytes)
                                 parsed["PAN_hex"] = toHex(panBytes)
                                 parsed["PAN"] = pan
                                 parsed["PAN_masked"] = maskPan(pan)
                                 foundPan = pan
                             }

                             // Expiry (5F24)
                             findTlvValue(recData, 0x5F24)?.let { e ->
                                 val expiry = decodeExpiryFrom5F24(e)
                                 if (!expiry.isNullOrEmpty()) parsed["ExpiryYYMM"] = expiry
                                 parsed["ExpiryYYMM_hex"] = toHex(e)
                                 foundExpiry = expiry
                             }

                             if (foundPan != null && (foundTrack2 != null || foundExpiry != null)) break
                         }
                         if (foundPan != null && (foundTrack2 != null || foundExpiry != null)) break
                     }

                     if (foundPan != null) break
                 }

                 listener.onParsed(parsed.toMap())

            } catch (e: Exception) {
                listener.onError("Exception: ${e.message}")
            } finally {
                try {
                    iso?.close()
                } catch (_: Exception) {
                }
            }
        }
    }
}
