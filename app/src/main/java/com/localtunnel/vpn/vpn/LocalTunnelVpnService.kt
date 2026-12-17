package com.localtunnel.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.localtunnel.vpn.MainActivity
import com.localtunnel.vpn.R
import com.localtunnel.vpn.config.ConfigManager
import com.localtunnel.vpn.config.TunnelConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * خدمة الـ VPN المحلية الأساسية (تعمل بنفس آلية AdGuard على أندرويد):
 * تنشئ واجهة TUN محلية على الجهاز بدون روت وبدون خادم خارجي، وتلتقط الحزم محلياً.
 */
class LocalTunnelVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnelJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val encodedConfig = intent.getStringExtra(EXTRA_ENCRYPTED_CONFIG)
                val config = encodedConfig
                    ?.let { runCatching { ConfigManager.importEncrypted(it) }.getOrNull() }
                    ?: TunnelConfig()
                startVpn(config)
            }
        }
        return START_STICKY
    }

    private fun startVpn(config: TunnelConfig) {
        if (tunnelJob?.isActive == true) return

        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification(config.mode.labelAr))

        // بناء واجهة TUN المحلية (نفس الآلية التي يستخدمها AdGuard في وضع Local VPN)
        val builder = Builder()
            .setSession("LocalTunnel VPN")
            .setMtu(1500)
            .addAddress(VIRTUAL_VPN_ADDRESS, 32)
            .addDnsServer(VIRTUAL_DNS_ADDRESS)
            // توجيه حركة DNS فقط إلى واجهة TUN المحلية حتى يبقى التصفح سريعاً ومباشراً دون الحاجة لمكدس TCP كامل
            .addRoute(VIRTUAL_DNS_ADDRESS, 32)

        // استثناء التطبيق نفسه لمنع حدوث حلقة توجيه (Routing Loop)
        runCatching { builder.addDisallowedApplication(packageName) }

        vpnInterface = builder.establish()
        val pfd = vpnInterface
        if (pfd == null) {
            TunnelState.log("فشل إنشاء واجهة TUN المحلية (تحقق من صلاحية VPN).")
            stopVpn()
            return
        }

        TunnelState.setRunning(true, "متصل (${config.mode.labelAr})")
        TunnelState.log("تم تشغيل واجهة VPN المحلية على $VIRTUAL_VPN_ADDRESS (DNS محلي: $VIRTUAL_DNS_ADDRESS)")

        val dnsHandler = LocalDnsHandler(this, config.upstreamDns, config.blockedDomains)
        val connector = TunnelConnector(this)

        tunnelJob = serviceScope.launch {
            // في أوضاع Payload أو SNI نجري اختبار مصافحة مع الخادم المحلي المُعدّ
            when (config.mode) {
                ConnectionMode.CUSTOM_PAYLOAD -> connector.testCustomPayloadHandshake(config)
                ConnectionMode.SNI_TUNNEL -> connector.testSniHandshake(config)
                ConnectionMode.LOCAL_DNS_FILTER -> {
                    TunnelState.log("تم تفعيل فلترة النطاقات المحلية (${config.blockedDomains.size} نطاق محظور).")
                }
            }

            runPacketLoop(pfd, dnsHandler)
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, dnsHandler: LocalDnsHandler) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        while (serviceScope.isActive && vpnInterface != null) {
            val length = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (length <= 0) continue

            val udpPacket = PacketParser.parseIpv4Udp(buffer, length) ?: continue
            if (udpPacket.destPort == 53) {
                // معالجة كل استعلام DNS في Coroutine مستقلة حتى لا يتعطل تدفق الحزم
                serviceScope.launch {
                    val dnsResponse = dnsHandler.handleDnsQuery(udpPacket.payload) ?: return@launch
                    val responsePacket = PacketParser.buildIpv4UdpResponse(udpPacket, dnsResponse)
                    synchronized(output) {
                        runCatching { output.write(responsePacket) }
                    }
                }
            }
        }
    }

    private fun stopVpn() {
        tunnelJob?.cancel()
        tunnelJob = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        TunnelState.setRunning(false, "غير متصل")
        TunnelState.log("تم إيقاف شبكة VPN المحلية.")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "خدمة LocalTunnel VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(modeText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalTunnelVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("نشط: $modeText")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "إيقاف", stopIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.localtunnel.vpn.START"
        const val ACTION_STOP = "com.localtunnel.vpn.STOP"
        const val EXTRA_ENCRYPTED_CONFIG = "extra_encrypted_config"
        private const val VIRTUAL_VPN_ADDRESS = "10.10.0.2"
        private const val VIRTUAL_DNS_ADDRESS = "10.10.0.1"
        private const val CHANNEL_ID = "local_tunnel_vpn_channel"
        private const val NOTIFICATION_ID = 1001
    }
}
