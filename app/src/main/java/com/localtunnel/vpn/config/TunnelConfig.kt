package com.localtunnel.vpn.config

import android.util.Base64
import com.localtunnel.vpn.vpn.ConnectionMode
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class TunnelConfig(
    val mode: ConnectionMode = ConnectionMode.LOCAL_DNS_FILTER,
    val upstreamDns: String = "1.1.1.1",
    val proxyHost: String = "127.0.0.1",
    val proxyPort: Int = 8080,
    val customPayload: String = "GET / HTTP/1.1[crlf]Host: example.com[crlf]Connection: Keep-Alive[crlf][crlf]",
    val sniHost: String = "example.com",
    val blockedDomains: List<String> = DEFAULT_BLOCKED_DOMAINS,
    val locked: Boolean = false,
    val note: String = ""
) {
    companion object {
        val DEFAULT_BLOCKED_DOMAINS = listOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "ads.facebook.com",
            "analytics.tiktok.com"
        )
    }
}

/**
 * تصدير واستيراد ملفات الإعدادات المشفرة بامتداد .ltun (بآلية مشابهة لملفات .hat)
 * باستخدام تشفير AES-256-GCM مع إمكانية قفل الإعدادات وإضافة رسالة للمستخدم.
 */
object ConfigManager {
    private const val MAGIC_HEADER = "LTUN1:"
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val PBKDF2_ITERATIONS = 10_000
    // في التطبيقات الإنتاجية يُفضّل اشتقاق المفتاح من عبارة مرور يدخلها المستخدم
    private const val DEFAULT_PASSPHRASE = "LocalTunnelVPN-Config-Key-v1"

    fun exportEncrypted(config: TunnelConfig, passphrase: String = DEFAULT_PASSPHRASE): String {
        val json = JSONObject().apply {
            put("mode", config.mode.name)
            put("upstreamDns", config.upstreamDns)
            put("proxyHost", config.proxyHost)
            put("proxyPort", config.proxyPort)
            put("customPayload", config.customPayload)
            put("sniHost", config.sniHost)
            put("blockedDomains", JSONArray(config.blockedDomains))
            put("locked", config.locked)
            put("note", config.note)
        }.toString().toByteArray(StandardCharsets.UTF_8)

        val random = SecureRandom()
        val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }

        val key = deriveKey(passphrase, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        val ciphertext = cipher.doFinal(json)

        val combined = ByteArray(salt.size + iv.size + ciphertext.size)
        System.arraycopy(salt, 0, combined, 0, salt.size)
        System.arraycopy(iv, 0, combined, salt.size, iv.size)
        System.arraycopy(ciphertext, 0, combined, salt.size + iv.size, ciphertext.size)

        return MAGIC_HEADER + Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    fun importEncrypted(rawContent: String, passphrase: String = DEFAULT_PASSPHRASE): TunnelConfig {
        val trimmed = rawContent.trim()
        require(trimmed.startsWith(MAGIC_HEADER)) { "صيغة ملف .ltun غير صالحة" }

        val combined = Base64.decode(trimmed.removePrefix(MAGIC_HEADER), Base64.DEFAULT)
        require(combined.size > SALT_BYTES + IV_BYTES) { "الملف تالف أو غير مكتمل" }

        val salt = combined.copyOfRange(0, SALT_BYTES)
        val iv = combined.copyOfRange(SALT_BYTES, SALT_BYTES + IV_BYTES)
        val ciphertext = combined.copyOfRange(SALT_BYTES + IV_BYTES, combined.size)

        val key = deriveKey(passphrase, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        val plaintext = String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8)

        val json = JSONObject(plaintext)
        val domainsArray = json.optJSONArray("blockedDomains")
        val domains = buildList {
            if (domainsArray != null) {
                for (i in 0 until domainsArray.length()) {
                    val d = domainsArray.optString(i).trim()
                    if (d.isNotEmpty()) add(d)
                }
            }
        }

        val modeName = json.optString("mode", ConnectionMode.LOCAL_DNS_FILTER.name)
        val mode = runCatching { ConnectionMode.valueOf(modeName) }
            .getOrDefault(ConnectionMode.LOCAL_DNS_FILTER)

        return TunnelConfig(
            mode = mode,
            upstreamDns = json.optString("upstreamDns", "1.1.1.1"),
            proxyHost = json.optString("proxyHost", "127.0.0.1"),
            proxyPort = json.optInt("proxyPort", 8080),
            customPayload = json.optString("customPayload", ""),
            sniHost = json.optString("sniHost", ""),
            blockedDomains = domains.ifEmpty { TunnelConfig.DEFAULT_BLOCKED_DOMAINS },
            locked = json.optBoolean("locked", false),
            note = json.optString("note", "")
        )
    }

    private fun deriveKey(passphrase: String, salt: ByteArray): SecretKeySpec {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, PBKDF2_ITERATIONS, 256)
        return SecretKeySpec(factory.generateSecret(spec).encoded, "AES")
    }
}
