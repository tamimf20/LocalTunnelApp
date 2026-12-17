package com.localtunnel.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.localtunnel.vpn.config.ConfigManager
import com.localtunnel.vpn.config.TunnelConfig
import com.localtunnel.vpn.databinding.ActivityMainBinding
import com.localtunnel.vpn.vpn.ConnectionMode
import com.localtunnel.vpn.vpn.LocalTunnelVpnService
import com.localtunnel.vpn.vpn.TunnelState
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var currentConfig = TunnelConfig()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchVpnService()
        } else {
            Toast.makeText(this, "يجب منح إذن VPN لتشغيل النفق المحلي", Toast.LENGTH_SHORT).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* نتابع سواء تم القبول أو الرفض */ }

    private val exportConfigLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        uri ?: return@registerForActivityResult
        runCatching {
            val cfg = readConfigFromUi()
            val encrypted = ConfigManager.exportEncrypted(cfg)
            contentResolver.openOutputStream(uri)?.use { it.write(encrypted.toByteArray()) }
            Toast.makeText(this, "تم تصدير ملف الإعدادات المشفر (.ltun)", Toast.LENGTH_SHORT).show()
            TunnelState.log("تم تصدير ملف الإعدادات المشفر بنجاح.")
        }.onFailure {
            Toast.makeText(this, "فشل التصدير: ${it.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private val importConfigLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri ?: return@registerForActivityResult
        runCatching {
            val content = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                ?: error("تعذر قراءة الملف")
            currentConfig = ConfigManager.importEncrypted(content)
            applyConfigToUi(currentConfig)
            val noteMsg = if (currentConfig.note.isNotBlank()) " — ${currentConfig.note}" else ""
            Toast.makeText(this, "تم استيراد الإعدادات بنجاح$noteMsg", Toast.LENGTH_LONG).show()
            TunnelState.log("تم استيراد ملف .ltun (${if (currentConfig.locked) "مقفول" else "قابل للتعديل"}).$noteMsg")
        }.onFailure {
            Toast.makeText(this, "فشل الاستيراد: ${it.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModeSpinner()
        applyConfigToUi(currentConfig)
        setupListeners()
        observeTunnelState()
        requestNotificationPermissionIfNeeded()
    }

    private fun setupModeSpinner() {
        val labels = ConnectionMode.entries.map { it.labelAr }
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        binding.spinnerMode.adapter = adapter
    }

    private fun setupListeners() {
        binding.btnToggleVpn.setOnClickListener {
            if (TunnelState.stats.value.isRunning) {
                stopVpnService()
            } else {
                prepareAndStartVpn()
            }
        }

        binding.btnExport.setOnClickListener {
            exportConfigLauncher.launch("config.ltun")
        }

        binding.btnImport.setOnClickListener {
            importConfigLauncher.launch(arrayOf("*/*"))
        }

        binding.btnClearLog.setOnClickListener {
            TunnelState.clearLogs()
        }
    }

    private fun observeTunnelState() {
        lifecycleScope.launch {
            TunnelState.stats.collect { stats ->
                binding.tvStatus.text = stats.statusText
                binding.tvCounters.text = "الاستعلامات: ${stats.totalQueries}  |  المحظورة: ${stats.blockedQueries}"
                binding.btnToggleVpn.text = if (stats.isRunning) "إيقاف VPN المحلي" else "بدء VPN المحلي"
            }
        }

        lifecycleScope.launch {
            TunnelState.logs.collect { lines ->
                binding.tvLogs.text = if (lines.isEmpty()) "سجل الاتصال جاهز..." else lines.joinToString("\n")
            }
        }
    }

    private fun prepareAndStartVpn() {
        currentConfig = readConfigFromUi()
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val encoded = ConfigManager.exportEncrypted(currentConfig)
        val intent = Intent(this, LocalTunnelVpnService::class.java).apply {
            action = LocalTunnelVpnService.ACTION_START
            putExtra(LocalTunnelVpnService.EXTRA_ENCRYPTED_CONFIG, encoded)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, LocalTunnelVpnService::class.java).apply {
            action = LocalTunnelVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun readConfigFromUi(): TunnelConfig {
        if (currentConfig.locked) return currentConfig
        val selectedMode = ConnectionMode.entries[binding.spinnerMode.selectedItemPosition]
        val domains = binding.etBlockedDomains.text.toString()
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }

        return TunnelConfig(
            mode = selectedMode,
            upstreamDns = binding.etUpstreamDns.text.toString().trim().ifEmpty { "1.1.1.1" },
            proxyHost = binding.etProxyHost.text.toString().trim().ifEmpty { "127.0.0.1" },
            proxyPort = binding.etProxyPort.text.toString().toIntOrNull() ?: 8080,
            customPayload = binding.etPayload.text.toString(),
            sniHost = binding.etSniHost.text.toString().trim(),
            blockedDomains = domains,
            locked = binding.cbLockExport.isChecked,
            note = "إعدادات LocalTunnel VPN"
        )
    }

    private fun applyConfigToUi(config: TunnelConfig) {
        binding.spinnerMode.setSelection(config.mode.ordinal)
        binding.etUpstreamDns.setText(config.upstreamDns)
        binding.etProxyHost.setText(if (config.locked) "••••••" else config.proxyHost)
        binding.etProxyPort.setText(if (config.locked) "••••" else config.proxyPort.toString())
        binding.etPayload.setText(if (config.locked) "إعدادات محمية (مقفولة)" else config.customPayload)
        binding.etSniHost.setText(if (config.locked) "••••••" else config.sniHost)
        binding.etBlockedDomains.setText(config.blockedDomains.joinToString("\n"))
        binding.cbLockExport.isChecked = config.locked

        val editable = !config.locked
        binding.spinnerMode.isEnabled = editable
        binding.etUpstreamDns.isEnabled = editable
        binding.etProxyHost.isEnabled = editable
        binding.etProxyPort.isEnabled = editable
        binding.etPayload.isEnabled = editable
        binding.etSniHost.isEnabled = editable
        binding.etBlockedDomains.isEnabled = editable
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
