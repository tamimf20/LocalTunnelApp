package com.localtunnel.vpn.vpn

import android.net.VpnService
import com.localtunnel.vpn.config.TunnelConfig
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * وحدة اختبار وإنشاء الاتصال عبر HTTP Payload المخصص أو مصافحة TLS/SNI
 * مع خادم محلي (LAN) أو بروكسي خاص باستخدام مقابس محمية بـ VpnService.protect().
 */
class TunnelConnector(private val vpnService: VpnService) {

    fun testCustomPayloadHandshake(config: TunnelConfig): Boolean {
        return try {
            Socket().use { socket ->
                vpnService.protect(socket)
                socket.connect(InetSocketAddress(config.proxyHost, config.proxyPort), 4000)
                socket.soTimeout = 4000

                val formattedPayload = config.customPayload
                    .replace("[crlf]", "\r\n")
                    .replace("[lf]", "\n")
                    .replace("[cr]", "\r")
                    .replace("[host]", config.sniHost)

                socket.getOutputStream().write(formattedPayload.toByteArray(Charsets.UTF_8))
                socket.getOutputStream().flush()

                val firstLine = BufferedReader(InputStreamReader(socket.getInputStream())).readLine()
                TunnelState.log("استجابة البروكسي (${config.proxyHost}:${config.proxyPort}): ${firstLine ?: "تم الاتصال"}")
                true
            }
        } catch (e: Exception) {
            TunnelState.log("تعذر الاتصال بالخادم المحلي (${config.proxyHost}:${config.proxyPort}): ${e.message}")
            false
        }
    }

    fun testSniHandshake(config: TunnelConfig): Boolean {
        return try {
            val rawSocket = Socket()
            vpnService.protect(rawSocket)
            rawSocket.connect(InetSocketAddress(config.proxyHost, config.proxyPort), 4000)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val sslSocket = factory.createSocket(
                rawSocket,
                config.sniHost,
                config.proxyPort,
                true
            ) as SSLSocket

            sslSocket.use { sock ->
                val params = sock.sslParameters
                params.serverNames = listOf(SNIHostName(config.sniHost))
                sock.sslParameters = params
                sock.soTimeout = 4000
                sock.startHandshake()
                TunnelState.log("نجحت مصافحة SNI مع ${config.sniHost} عبر ${sock.session.protocol}")
            }
            true
        } catch (e: Exception) {
            TunnelState.log("فشلت مصافحة SNI: ${e.message}")
            false
        }
    }
}
