package com.routercontrol.dn8245v

import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Direct local LAN REST client for Huawei DN8245V (WE Egypt / Global V500R02x).
 * Works exclusively inside the user's local Wi-Fi network without external servers.
 */
class HuaweiDN8245VClient {

    private var baseUrl: String = "http://192.168.1.1"
    private var csrfParam: String = ""
    private var csrfToken: String = ""
    private val cookieStore = HashMap<String, MutableList<Cookie>>()

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .cookieJar(object : CookieJar {
            override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                val list = cookieStore.getOrPut(url.host) { mutableListOf() }
                cookies.forEach { newCookie ->
                    list.removeAll { it.name == newCookie.name }
                    list.add(newCookie)
                }
            }
            override fun loadForRequest(url: HttpUrl): List<Cookie> {
                return cookieStore[url.host] ?: emptyList()
            }
        })
        .build()

    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    private fun extractCsrf(html: String) {
        val paramRegex = Regex("""name="csrf_param"\s+content="([^"]+)"""")
        val tokenRegex = Regex("""name="csrf_token"\s+content="([^"]+)"""")
        paramRegex.find(html)?.groupValues?.get(1)?.let { csrfParam = it }
        tokenRegex.find(html)?.groupValues?.get(1)?.let { csrfToken = it }
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun randomNonce(length: Int = 32): String {
        val chars = "0123456789abcdef"
        val rnd = SecureRandom()
        return (1..length).map { chars[rnd.nextInt(chars.length)] }.joinToString("")
    }

    fun login(gatewayIp: String, username: String, password: String): Pair<Boolean, String> {
        baseUrl = if (gatewayIp.startsWith("http")) gatewayIp.trimEnd('/') else "http://${gatewayIp.trim()}"
        return try {
            // 1. Fetch index page to scrape CSRF tokens & session cookie
            val indexResp = client.newCall(Request.Builder().url("$baseUrl/").get().build()).execute()
            val indexHtml = indexResp.body?.string().orEmpty()
            extractCsrf(indexHtml)

            // 2. Request SCRAM login nonce (/api/system/user_login_nonce)
            val firstNonce = randomNonce(32)
            val noncePayload = JSONObject().apply {
                put("csrf", JSONObject().put("csrf_param", csrfParam).put("csrf_token", csrfToken))
                put("data", JSONObject().put("username", username).put("firstnonce", firstNonce))
            }
            val nonceReq = Request.Builder()
                .url("$baseUrl/api/system/user_login_nonce")
                .post(noncePayload.toString().toRequestBody(jsonMedia))
                .header("Referer", "$baseUrl/")
                .build()
            val nonceResp = client.newCall(nonceReq).execute()
            val nonceBody = nonceResp.body?.string().orEmpty()

            if (!nonceResp.isSuccessful || !nonceBody.contains("servernonce")) {
                // Fallback: legacy Basic/form hash login used on select WE firmware versions
                val legacyPayload = JSONObject().apply {
                    put("csrf", JSONObject().put("csrf_param", csrfParam).put("csrf_token", csrfToken))
                    put("data", JSONObject().put("UserName", username).put("Password", sha256Hex(password)))
                }
                val legReq = Request.Builder()
                    .url("$baseUrl/api/system/user_login")
                    .post(legacyPayload.toString().toRequestBody(jsonMedia))
                    .header("Referer", "$baseUrl/")
                    .build()
                val legResp = client.newCall(legReq).execute()
                val legBody = legResp.body?.string().orEmpty()
                return if (legResp.isSuccessful && !legBody.contains("errorCategory")) {
                    Pair(true, "تم الاتصال بالراوتر بنجاح")
                } else {
                    Pair(false, "تعذر تسجيل الدخول — تحقق من اسم المستخدم وكلمة المرور أو إصدار السوفت وير")
                }
            }

            val nonceJson = JSONObject(nonceBody)
            nonceJson.optJSONObject("csrf")?.let {
                csrfParam = it.optString("csrf_param", csrfParam)
                csrfToken = it.optString("csrf_token", csrfToken)
            }
            val serverNonce = nonceJson.getString("servernonce")
            val salt = nonceJson.optString("salt", "")
            val iterations = nonceJson.optInt("iterations", 100)

            // 3. Submit SCRAM proof to /api/system/user_login
            val authMsg = "$firstNonce,$serverNonce,$serverNonce"
            val saltedPwd = pbkdf2Hex(password, salt, iterations)
            val clientKey = hmacSha256Hex(saltedPwd, "Client Key")
            val storedKey = sha256Hex(clientKey)
            val clientSig = hmacSha256Hex(storedKey, authMsg)
            val clientProof = xorHex(clientKey, clientSig)

            val loginPayload = JSONObject().apply {
                put("csrf", JSONObject().put("csrf_param", csrfParam).put("csrf_token", csrfToken))
                put("data", JSONObject().put("clientproof", clientProof).put("finalnonce", serverNonce))
            }
            val loginReq = Request.Builder()
                .url("$baseUrl/api/system/user_login")
                .post(loginPayload.toString().toRequestBody(jsonMedia))
                .header("Referer", "$baseUrl/")
                .build()
            val loginResp = client.newCall(loginReq).execute()
            val loginBody = loginResp.body?.string().orEmpty()
            val loginJson = runCatching { JSONObject(loginBody) }.getOrNull()
            if (loginJson != null && loginJson.optString("errcode", "0") == "0") {
                loginJson.optJSONObject("csrf")?.let {
                    csrfParam = it.optString("csrf_param", csrfParam)
                    csrfToken = it.optString("csrf_token", csrfToken)
                }
                Pair(true, "تم الاتصال براوتر Huawei DN8245V بنجاح")
            } else {
                Pair(false, "كلمة المرور غير صحيحة أو الجلسة مرفوضة")
            }
        } catch (e: Exception) {
            Pair(false, "فشل الاتصال بالراوتر (${e.localizedMessage ?: "تأكد من الاتصال بواي فاي الراوتر"})")
        }
    }

    fun fetchOverviewJson(): String {
        val result = JSONObject()
        try {
            val infoResp = client.newCall(Request.Builder().url("$baseUrl/api/system/deviceinfo").get().build()).execute()
            val infoStr = infoResp.body?.string().orEmpty()
            val infoObj = runCatching { JSONObject(infoStr) }.getOrNull()
            result.put("model", infoObj?.optString("DeviceName", "Huawei DN8245V") ?: "Huawei DN8245V")
            result.put("uptime", infoObj?.optString("UpTime", "--") ?: "--")
            result.put("lineStatus", "متصل")

            val hostResp = client.newCall(Request.Builder().url("$baseUrl/api/ntwk/lanhost").get().build()).execute()
            val hostStr = hostResp.body?.string().orEmpty()
            val devicesArr = JSONArray()
            val rawArr = runCatching { JSONArray(hostStr) }.getOrNull()
            if (rawArr != null) {
                for (i in 0 until rawArr.length()) {
                    val item = rawArr.getJSONObject(i)
                    devicesArr.put(JSONObject().apply {
                        put("name", item.optString("HostName", item.optString("ActualName", "جهاز غير معروف")))
                        put("ip", item.optString("IPAddress", ""))
                        put("mac", item.optString("MACAddress", ""))
                        put("blocked", item.optBoolean("Blocked", false))
                    })
                }
            }
            result.put("devices", devicesArr)
        } catch (_: Exception) {
            result.put("devices", JSONArray())
        }
        return result.toString()
    }

    fun setMacBlocked(mac: String, block: Boolean): Boolean {
        return try {
            val payload = JSONObject().apply {
                put("csrf", JSONObject().put("csrf_param", csrfParam).put("csrf_token", csrfToken))
                put("data", JSONObject().put("MACAddress", mac).put("Enable", block))
            }
            val req = Request.Builder()
                .url("$baseUrl/api/ntwk/macfilter")
                .post(payload.toString().toRequestBody(jsonMedia))
                .header("Referer", "$baseUrl/")
                .build()
            client.newCall(req).execute().isSuccessful
        } catch (_: Exception) {
            false
        }
    }

    fun reboot(): Boolean {
        return try {
            val payload = JSONObject().apply {
                put("csrf", JSONObject().put("csrf_param", csrfParam).put("csrf_token", csrfToken))
                put("data", JSONObject().put("Control", 1))
            }
            val req = Request.Builder()
                .url("$baseUrl/api/service/reboot.cgi")
                .post(payload.toString().toRequestBody(jsonMedia))
                .header("Referer", "$baseUrl/")
                .build()
            client.newCall(req).execute().isSuccessful
        } catch (_: Exception) {
            false
        }
    }

    private fun pbkdf2Hex(password: String, saltHex: String, iterations: Int): String {
        val saltBytes = saltHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        val initial = mac.doFinal(saltBytes + byteArrayOf(0, 0, 0, 1))
        val out = initial.copyOf()
        var prev = initial
        for (i in 1 until iterations) {
            prev = mac.doFinal(prev)
            for (j in out.indices) out[j] = (out[j].toInt() xor prev[j].toInt()).toByte()
        }
        return out.joinToString("") { "%02x".format(it) }
    }

    private fun hmacSha256Hex(keyHex: String, data: String): String {
        val keyBytes = keyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        return mac.doFinal(data.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    private fun xorHex(a: String, b: String): String {
        val len = minOf(a.length, b.length) / 2
        return (0 until len).joinToString("") { i ->
            val x = a.substring(i * 2, i * 2 + 2).toInt(16)
            val y = b.substring(i * 2, i * 2 + 2).toInt(16)
            "%02x".format(x xor y)
        }
    }
}
