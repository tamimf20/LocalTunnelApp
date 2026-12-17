package com.localtunnel.vpn.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ConnectionMode(val labelAr: String) {
    LOCAL_DNS_FILTER("VPN محلي (فلترة DNS مثل AdGuard)"),
    CUSTOM_PAYLOAD("نفق مخصص (HTTP Payload Injection)"),
    SNI_TUNNEL("نفق SNI (TLS Handshake)")
}

data class TunnelStats(
    val isRunning: Boolean = false,
    val statusText: String = "غير متصل",
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val startedAtMillis: Long = 0L
)

object TunnelState {
    private val _stats = MutableStateFlow(TunnelStats())
    val stats: StateFlow<TunnelStats> = _stats.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun setRunning(running: Boolean, status: String) {
        _stats.value = _stats.value.copy(
            isRunning = running,
            statusText = status,
            startedAtMillis = if (running) System.currentTimeMillis() else 0L
        )
    }

    fun recordQuery(blocked: Boolean) {
        val current = _stats.value
        _stats.value = current.copy(
            totalQueries = current.totalQueries + 1,
            blockedQueries = if (blocked) current.blockedQueries + 1 else current.blockedQueries
        )
    }

    fun resetCounters() {
        _stats.value = TunnelStats()
    }

    fun log(message: String) {
        val stamped = "[${timeFormat.format(Date())}] $message"
        val updated = (_logs.value + stamped).takeLast(120)
        _logs.value = updated
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}
