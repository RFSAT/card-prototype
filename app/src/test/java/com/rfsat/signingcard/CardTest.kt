package com.rfsat.signingcard

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Checks the Kotlin version against the shared sample messages. */
class VectorTest {
    private val v = JSONObject(javaClass.getResource("/vectors.json")!!.readText())
    private fun b(k: String) = v.getString(k).unhex()

    @Test fun decodesAndVerifies() {
        val r = Protocol.decodeRequest(b("request"))!!
        assertEquals(90000L, r.amount); assertEquals("Example Shop", r.payee); assertEquals(978, r.currency); assertEquals(1800000000L, r.expires)
        assertTrue(Protocol.verify(Protocol.publicKey(b("bankPublicKey")), b("requestSignature"), b("request")))
        assertEquals(v.getString("requestDigest"), Protocol.sha256(b("request")).hex())
        assertEquals(v.getString("approvalBody"), Protocol.approvalBody(b("requestDigest"), 7).hex())
        for (s in listOf("normal", "duress")) {
            val a = v.getJSONObject(s).getString("approval").unhex()
            assertEquals(Protocol.APPROVAL_LEN, a.size)
            assertTrue(Protocol.verify(Protocol.publicKey(b("cardPublicKey")), a.copyOfRange(57, 121), a.copyOf(57)))
        }
    }
    @Test fun rejectsMalformed() {
        val r = b("request")
        for (i in r.indices) assertNull(Protocol.decodeRequest(r.copyOf(i)))
        assertNull(Protocol.decodeRequest(r + 65))
        assertNull(Protocol.decodeRequest(r.copyOf().also { it[50] = 7 }))
        assertThrows(IllegalArgumentException::class.java) { Protocol.publicKey(b("bankPublicKey").also { it[64] = (it[64] + 1).toByte() }) }
    }
    @Test fun signatureFormatsConvert() {
        val k = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        repeat(2000) { // enough to meet short r and s values
            val m = byteArrayOf(it.toByte(), (it shr 8).toByte())
            val der = Signature.getInstance("SHA256withECDSA").run { initSign(k.private); update(m); sign() }
            val raw = Protocol.derToRaw(der)
            assertEquals(64, raw.size); assertArrayEquals(der, Protocol.rawToDer(raw)); assertTrue(Protocol.verify(k.public, raw, m))
        }
    }
    @Test fun readsAmounts() {
        assertEquals(2500L, Terminal.cents("25")); assertEquals(2550L, Terminal.cents("25,5")); assertEquals(2505L, Terminal.cents(" 25.05 "))
        for (s in listOf("", "0", "0.00", "-1", "1.234", "abc", "9999999")) assertNull(s, Terminal.cents(s))
        assertEquals("€1,234.05", euro(123405))
    }
}

/** Runs the app's card and phone code against a bank over HTTP: TestBank, or the lab server with -PbankDir. */
class BankTest {
    private class Mem : CardMemory {
        override var counter = 0; override var fails = 0; override var locked = false
        override fun save(counter: Int, fails: Int, locked: Boolean) { this.counter = counter; this.fails = fails; this.locked = locked }
    }
    private lateinit var stopBank: () -> Unit
    private lateinit var bank: BankClient
    private lateinit var url: String
    private var now = 0L
    private val card = CardEngine({ now })
    private val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val mem = Mem()

    @Before fun up() {
        val dir = System.getProperty("bank.dir")
        val port: Int
        if (dir == null) { val b = TestBank("t"); port = b.port; stopBank = b::stop }
        else {
            port = ServerSocket(0).use { it.localPort }
            val p = ProcessBuilder("node", File(dir, "server/server.js").path).redirectErrorStream(true)
                .apply { environment().putAll(mapOf("PORT" to "$port", "HOST" to "127.0.0.1", "ADMIN_TOKEN" to "t")) }.start()
            assertTrue(p.inputStream.bufferedReader().readLine().contains("Lab bank"))
            stopBank = { p.destroy(); p.waitFor() }
        }
        url = "127.0.0.1:$port"; bank = BankClient(url)
        val i = bank.issue(Protocol.rawPublicKey(keys.public), "t")
        card.load(CardIdentity(i.cardId, Protocol.publicKey(i.bankKey), mem) { m -> Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(i.macKey, "HmacSHA256")); doFinal(m) } })
    }
    @After fun down() = stopBank()

    private fun sign(b: ByteArray) = Signature.getInstance("SHA256withECDSA").run { initSign(keys.private); update(b); sign() }
    private fun terminal(a: Terminal.Attack = Terminal.Attack.HONEST, cents: Long = 2500) = Terminal(bank, "Example Shop", cents, a)
    private fun Terminal.tap() = contact(card::transmit).also { card.deselect() }
    private fun approve(status: Int = Protocol.NORMAL): Boolean { now += 2000; return card.approve(card.shown!!, status, ::sign) }
    private fun log() = java.net.URI("http://$url/api/admin/log").toURL().openConnection().apply { setRequestProperty("x-admin-token", "t") }.getInputStream().readBytes().decodeToString()

    @Test fun honest() {
        val t = terminal(); assertEquals("Sent to the card", t.tap().title); assertEquals(2500L, card.shown!!.request.amount)
        assertEquals("Waiting for approval", t.tap().title); assertTrue(approve())
        assertEquals(Terminal.Kind.GOOD, t.tap().kind); assertEquals(CardEngine.State.IDLE, card.state); assertEquals(1, mem.counter)
        val u = terminal(); u.tap(); approve(); assertEquals(Terminal.Kind.GOOD, u.tap().kind); assertEquals(2, mem.counter)
    }
    @Test fun attacks() {
        assertEquals("Blocked by the card", terminal(Terminal.Attack.ALTER).tap().title); assertNull(card.shown)
        for ((a, title) in listOf(Terminal.Attack.LIE to "The attack worked", Terminal.Attack.REPLAY to "Second copy refused", Terminal.Attack.MOVE to "Refused by the bank")) {
            val t = terminal(a); t.tap(); assertEquals(if (a == Terminal.Attack.LIE) 25000L else 2500L, card.shown!!.request.amount)
            approve(); assertEquals(a.name, title, t.tap().title)
        }
        assertEquals(2, log().split("payment_paid").size - 1)
    }
    @Test fun duressLooksPaid() {
        val t = terminal(); t.tap(); approve(Protocol.DURESS); val s = t.tap()
        assertEquals("Paid", s.title); assertTrue(log().contains("duress_alert")); assertFalse(log().contains("payment_paid"))
    }
    @Test fun lostContactCarriesOn() {
        for (lostAt in 1..6) {
            val t = terminal(cents = 100); var n = 0; var approved = false; var s: Terminal.Step? = null
            repeat(6) { round ->
                if (s?.done == true) return@repeat
                try { s = t.contact { c -> n++; val r = card.transmit(c); if (n == lostAt || n == lostAt + 5) throw java.io.IOException("lost"); r } } catch (_: java.io.IOException) {}
                card.deselect()
                if (!approved && round > 0 && card.state == CardEngine.State.WAITING) { approve(); approved = card.state == CardEngine.State.APPROVED }
                else if (card.state == CardEngine.State.WAITING) approve()
            }
            assertEquals("lost at $lostAt", "Paid", s?.title)
        }
        assertEquals(6, log().split("payment_paid").size - 1)
    }
    @Test fun screenRules() {
        val t = terminal(); t.tap(); val s = card.shown!!
        assertFalse("too soon", card.approve(s, 1, ::sign))
        card.transmit(Protocol.SELECT); assertEquals(Protocol.BUSY, Protocol.status(card.transmit(Protocol.apdu(Protocol.PUT, ByteArray(80)))))
        now += 61_000; card.tick(); assertEquals(CardEngine.State.DECLINED, card.state); assertFalse(card.approve(s, 1, ::sign))
        assertEquals("Declined", t.tap().title)
        // An approval prompt opened for one request can't approve the next.
        terminal().tap(); val old = card.shown!!; now += 2000; card.transmit(Protocol.SELECT); card.transmit(Protocol.apdu(Protocol.CANCEL)); terminal().tap(); now += 2000
        assertFalse(card.approve(old, 1, ::sign)); assertEquals(0, mem.counter)
    }
    @Test fun locksAfterThreeWrongFingers() {
        val t = terminal(); t.tap(); repeat(3) { card.wrongFinger() }
        assertEquals(CardEngine.State.LOCKED, card.state); assertEquals("Card locked", t.tap().title); assertTrue(mem.locked)
    }
    @Test fun failedSignatureLeavesNoResult() {
        val t = terminal(); t.tap(); now += 2000
        assertThrows(IllegalStateException::class.java) { card.approve(card.shown!!, 1) { error("sensor") } }
        assertEquals(CardEngine.State.WAITING, card.state); assertTrue(approve()); assertEquals(Terminal.Kind.GOOD, t.tap().kind)
    }
    @Test fun bankProblems() {
        assertEquals("admin_token_required", assertThrows(BankException::class.java) { bank.issue(Protocol.rawPublicKey(keys.public), "wrong") }.code)
        assertTrue(terminal(cents = 200_000).tap().detail.contains("€1,000"))
        val t = terminal(); t.tap(); approve(); stopBank()
        assertEquals("Bank not reachable", t.tap().title)
    }
    @Test fun badInputNeverThrows() {
        val r = java.util.Random(1); card.transmit(Protocol.SELECT)
        repeat(20000) { val b = ByteArray(r.nextInt(300)); r.nextBytes(b); if (b.size > 4 && it % 2 == 0) { b[0] = 0x80.toByte(); b[1] = ((1 + r.nextInt(4)) shl 4).toByte(); if (b.size > 6) b[4] = (b.size - 5).toByte() }; assertTrue(card.transmit(b).size >= 2) }
    }
}
