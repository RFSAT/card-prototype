package com.rfsat.signingcard

import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI

/** [code] is the bank's reason, or "unreachable". */
class BankException(val code: String) : Exception(code)

/** Talks to server/server.js. Lab traffic is plain HTTP. Never call from the main thread. */
class BankClient(address: String) {
    private val base = address.trim().trimEnd('/').let { if (it.startsWith("http://") || it.startsWith("https://")) it else "http://$it" }

    class Payment(val id: String, val request: ByteArray)
    class Issued(val cardId: ByteArray, val macKey: ByteArray, val bankKey: ByteArray)

    fun issue(publicKey: ByteArray, token: String): Issued = parse {
        val r = call("/api/cards", JSONObject().put("publicKey", publicKey.hex()), token.trim())
        Issued(r.getString("cardId").unhex(), r.getString("macKey").unhex(), r.getString("bankPublicKey").unhex())
    }
    fun create(card: ByteArray, amount: Long, payee: String): Payment = parse {
        val r = call("/api/payments", JSONObject().put("card", card.hex()).put("amount", amount).put("payee", payee))
        Payment(r.getString("id"), r.getString("request").unhex())
    }
    fun submit(id: String, approval: ByteArray): String = parse { call("/api/payments/$id/approval", JSONObject().put("approval", approval.hex())).getString("state") }
    fun state(id: String): String = parse { call("/api/payments/$id", null).getString("state") }

    private fun <T> parse(f: () -> T): T = try { f() } catch (_: JSONException) { throw BankException("bad_reply") } catch (_: IllegalArgumentException) { throw BankException("bad_reply") }

    private fun call(path: String, body: JSONObject?, token: String? = null): JSONObject {
        try {
            val c = URI(base + path).toURL().openConnection() as HttpURLConnection
            try {
                c.connectTimeout = 4000; c.readTimeout = 6000; c.instanceFollowRedirects = false
                if (!token.isNullOrEmpty()) c.setRequestProperty("x-admin-token", token)
                if (body != null) {
                    c.requestMethod = "POST"; c.doOutput = true
                    c.setRequestProperty("content-type", "application/json")
                    c.outputStream.use { it.write(body.toString().toByteArray()) }
                }
                val code = c.responseCode
                val text = (if (code < 400) c.inputStream else c.errorStream)?.use { String(it.readBytes()) } ?: ""
                val json = JSONObject(text)
                if (code >= 400) throw BankException(json.optString("error", "bad_reply"))
                return json
            } finally { c.disconnect() }
        } catch (_: IOException) { throw BankException("unreachable") } catch (_: java.net.URISyntaxException) { throw BankException("bad_address") }
    }
}
