package com.localtunnel.vpn.vpn

import android.net.VpnService
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * محرك فلترة وتوجيه DNS المحلي (بنفس فكرة AdGuard Local VPN):
 * يقرأ اسم النطاق من حزمة DNS، ويحظره محلياً بـ NXDOMAIN إذا كان في قائمة الحظر،
 * أو يمرره إلى خادم DNS المختار عبر مقبس محمي بـ VpnService.protect().
 */
class LocalDnsHandler(
    private val vpnService: VpnService,
    private val upstreamDns: String,
    blockedDomains: List<String>
) {
    private val blockSet: Set<String> = blockedDomains
        .map { it.trim().lowercase().removePrefix("*.") }
        .filter { it.isNotEmpty() }
        .toSet()

    fun handleDnsQuery(dnsPayload: ByteArray): ByteArray? {
        val domain = extractQueryDomain(dnsPayload) ?: return forwardUpstream(dnsPayload)
        val normalized = domain.lowercase()

        if (isBlocked(normalized)) {
            TunnelState.recordQuery(blocked = true)
            TunnelState.log("حظر محلي: $normalized")
            return buildNxDomainResponse(dnsPayload)
        }

        TunnelState.recordQuery(blocked = false)
        return forwardUpstream(dnsPayload)
    }

    private fun isBlocked(domain: String): Boolean {
        if (domain in blockSet) return true
        return blockSet.any { blocked -> domain.endsWith(".$blocked") }
    }

    private fun forwardUpstream(queryPayload: ByteArray): ByteArray? {
        return try {
            DatagramSocket().use { socket ->
                // protect() تمنع مرور مقبس التطبيق داخل نفق الـ VPN لتفادي الحلقة اللانهائية
                vpnService.protect(socket)
                socket.soTimeout = 3000

                val dnsAddress = InetAddress.getByName(upstreamDns)
                val outPacket = DatagramPacket(queryPayload, queryPayload.size, dnsAddress, 53)
                socket.send(outPacket)

                val responseBuf = ByteArray(2048)
                val inPacket = DatagramPacket(responseBuf, responseBuf.size)
                socket.receive(inPacket)
                responseBuf.copyOf(inPacket.length)
            }
        } catch (e: Exception) {
            TunnelState.log("خطأ في توجيه DNS: ${e.message}")
            null
        }
    }

    private fun extractQueryDomain(dns: ByteArray): String? {
        if (dns.size < 13) return null
        val labels = mutableListOf<String>()
        var idx = 12
        while (idx < dns.size) {
            val len = dns[idx].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0 || idx + 1 + len > dns.size) return null
            labels.add(String(dns, idx + 1, len, Charsets.US_ASCII))
            idx += 1 + len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".")
    }

    private fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val response = query.copyOf()
        if (response.size >= 12) {
            // QR=1 (استجابة), RD كما هو
            response[2] = ((response[2].toInt() and 0x01) or 0x81).toByte()
            // RA=1, RCODE=3 (NXDOMAIN)
            response[3] = 0x83.toByte()
            // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
            response[6] = 0; response[7] = 0
            response[8] = 0; response[9] = 0
            response[10] = 0; response[11] = 0
        }
        return response
    }
}
