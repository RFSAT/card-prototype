package com.rfsat.signingcard

import com.sun.net.httpserver.HttpServer
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** A small stand-in for the lab bank, so the tests need nothing outside this repository. */
class TestBank(private val token: String) {
    private class Card(val key: PublicKey, val mac: ByteArray, var counter: Int = 0)
    private class Pay(val card: String, val digest: ByteArray, var state: String = "pending")
    private val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val cards = HashMap<String, Card>()
    private val pays = HashMap<String, Pay>()
    private val log = JSONArray()
    private val http = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    val port get() = http.address.port
    fun stop() = http.stop(0)

    init {
        http.createContext("/api/") { x ->
            val text = x.requestBody.readBytes().decodeToString()
            val (code, out) = try { 200 to route(x.requestURI.path.removePrefix("/api/"), if (text.isEmpty()) JSONObject() else JSONObject(text), x.requestHeaders.getFirst("x-admin-token")).toString() }
            catch (e: BankException) { 400 to JSONObject().put("error", e.code).toString() }
            x.sendResponseHeaders(code, out.toByteArray().size.toLong()); x.responseBody.use { it.write(out.toByteArray()) }
        }
        http.start()
    }
    private fun random(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }
    private fun no(code: String): Nothing = throw BankException(code)
    private fun note(e: String) = log.put(JSONObject().put("event", e))

    @Synchronized private fun route(path: String, b: JSONObject, admin: String?): Any {
        val part = path.split("/")
        return when {
            path == "admin/log" -> if (admin == token) log else no("admin_token_required")
            path == "cards" -> {
                if (admin != token) no("admin_token_required")
                val id = random(8); val mac = random(32)
                cards[id.hex()] = Card(Protocol.publicKey(b.getString("publicKey").unhex()), mac)
                JSONObject().put("cardId", id.hex()).put("macKey", mac.hex()).put("bankPublicKey", Protocol.rawPublicKey(keys.public).hex())
            }
            path == "payments" -> {
                val card = b.getString("card"); if (card !in cards) no("unknown_card")
                val amount = b.getInt("amount"); if (amount > 100_000) no("over_limit")
                val payee = b.getString("payee").toByteArray(); val id = random(8)
                val req = ByteBuffer.allocate(48 + payee.size).put("CPP1".toByteArray()).put(1).put(card.unhex()).put(id).put(random(16))
                    .putInt(amount).putShort(978).putInt((System.currentTimeMillis() / 1000 + 120).toInt()).put(payee.size.toByte()).put(payee).array()
                pays[id.hex()] = Pay(card, Protocol.sha256(req))
                val sig = Signature.getInstance("SHA256withECDSA").run { initSign(keys.private); update(req); sign() }
                JSONObject().put("id", id.hex()).put("request", (req + Protocol.derToRaw(sig)).hex())
            }
            part.size == 2 -> view(part[1])
            else -> { approve(pays[part[1]] ?: no("unknown_payment"), b.getString("approval").unhex()); view(part[1]) }
        }
    }
    private fun view(id: String) = JSONObject().put("id", id).put("state", pays.getValue(id).state)
    private fun approve(p: Pay, a: ByteArray) {
        val c = cards.getValue(p.card)
        if (a.size != 121) no("malformed_approval")
        if (!a.copyOfRange(5, 37).contentEquals(p.digest)) no("approval_is_for_another_payment")
        if (!Protocol.verify(c.key, a.copyOfRange(57, 121), a.copyOf(57))) no("bad_card_signature")
        fun tag(s: Int) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(c.mac, "HmacSHA256")); doFinal(a.copyOf(41) + s.toByte()) }.copyOf(16)
        val duress = a.copyOfRange(41, 57).contentEquals(tag(2))
        if (!duress && !a.copyOfRange(41, 57).contentEquals(tag(1))) no("bad_status_tag")
        if (p.state != "pending") no("already_used")
        val n = ByteBuffer.wrap(a).getInt(37); if (n <= c.counter) no("old_counter")
        c.counter = n; p.state = "paid"; note(if (duress) "duress_alert" else "payment_paid")
    }
}
