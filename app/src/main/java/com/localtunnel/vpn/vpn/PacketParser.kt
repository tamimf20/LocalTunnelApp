package com.localtunnel.vpn.vpn

import java.nio.ByteBuffer

data class UdpIpv4Packet(
    val sourceIp: ByteArray,
    val destIp: ByteArray,
    val sourcePort: Int,
    val destPort: Int,
    val payload: ByteArray
)

/**
 * محلل وباني حزم IPv4/UDP الخام المقروءة من واجهة TUN المحلية.
 */
object PacketParser {
    private const val PROTO_UDP = 17

    fun parseIpv4Udp(packet: ByteArray, length: Int): UdpIpv4Packet? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP) return null

        val sourceIp = packet.copyOfRange(12, 16)
        val destIp = packet.copyOfRange(16, 20)

        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        val udpLen = ((packet[ihl + 4].toInt() and 0xFF) shl 8) or (packet[ihl + 5].toInt() and 0xFF)
        val payloadLen = udpLen - 8
        if (payloadLen <= 0 || ihl + 8 + payloadLen > length) return null

        val payload = packet.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        return UdpIpv4Packet(sourceIp, destIp, srcPort, dstPort, payload)
    }

    fun buildIpv4UdpResponse(
        originalRequest: UdpIpv4Packet,
        responsePayload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + responsePayload.size
        val buffer = ByteBuffer.allocate(totalLen)

        // --- IPv4 Header ---
        buffer.put(0x45.toByte()) // Version 4, IHL 5 (20 bytes)
        buffer.put(0x00.toByte()) // DSCP / ECN
        buffer.putShort(totalLen.toShort())
        buffer.putShort(0x0000.toShort()) // Identification
        buffer.putShort(0x4000.toShort()) // Flags: Don't Fragment
        buffer.put(64.toByte())           // TTL
        buffer.put(PROTO_UDP.toByte())    // Protocol: UDP
        buffer.putShort(0x0000.toShort()) // Checksum placeholder
        // عكس العناوين: الوجهة الأصلية تصبح المصدر للرد
        buffer.put(originalRequest.destIp)
        buffer.put(originalRequest.sourceIp)

        // حساب IPv4 Header Checksum
        val raw = buffer.array()
        val ipChecksum = computeChecksum(raw, 0, ipHeaderLen)
        raw[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        raw[11] = (ipChecksum and 0xFF).toByte()

        // --- UDP Header ---
        buffer.putShort(originalRequest.destPort.toShort())
        buffer.putShort(originalRequest.sourcePort.toShort())
        buffer.putShort((udpHeaderLen + responsePayload.size).toShort())
        buffer.putShort(0x0000.toShort()) // UDP checksum 0 مسموح به في IPv4 (RFC 768)

        // --- UDP Payload ---
        buffer.put(responsePayload)
        return raw
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            val high = (data[i].toInt() and 0xFF) shl 8
            val low = if (i + 1 < offset + length) (data[i + 1].toInt() and 0xFF) else 0
            sum += (high or low)
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            i += 2
        }
        return sum.inv() and 0xFFFF
    }
}
