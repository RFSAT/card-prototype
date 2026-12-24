package com.rfsat.signingcard

import java.security.PublicKey

/** Counter and lock survive a restart. [save] must have reached storage when it returns. */
interface CardMemory {
    val counter: Int
    val fails: Int
    val locked: Boolean
    fun save(counter: Int, fails: Int, locked: Boolean)
}

class CardIdentity(val cardId: ByteArray, val bankKey: PublicKey, val memory: CardMemory, val hmac: (ByteArray) -> ByteArray)

/** The card's behaviour, without any Android code. Mirrors src/card.js and answers the same NFC commands. */
class CardEngine(private val clock: () -> Long, private val settleMs: Long = 1000, private val timeoutMs: Long = 60_000) {
    enum class State { BLANK, IDLE, WAITING, APPROVED, DECLINED, LOCKED }

    /** One request on screen. An approval is accepted only for the same object. */
    class Shown(val bytes: ByteArray, val request: Protocol.Request, val at: Long)

    @Volatile var state = State.BLANK; private set
    @Volatile var shown: Shown? = null; private set
    @Volatile var onChange: () -> Unit = {}
    private var id: CardIdentity? = null
    private var result: ByteArray? = null
    private var selected = false
    private var working = false

    val fails get() = id?.memory?.fails ?: 0

    @Synchronized fun load(identity: CardIdentity?) {
        id = identity; shown = null; result = null; selected = false
        state = when { identity == null -> State.BLANK; identity.memory.locked -> State.LOCKED; else -> State.IDLE }
        onChange()
    }
    private fun set(s: State) { state = s; onChange() }

    @Synchronized fun tick() {
        val s = shown ?: return
        if (state == State.WAITING && !working && clock() - s.at > timeoutMs) { shown = null; set(State.DECLINED) }
    }
    @Synchronized fun deselect() { selected = false }

    @Synchronized fun transmit(cmd: ByteArray): ByteArray {
        if (cmd.size < 4) return Protocol.reply(Protocol.WRONG_LENGTH)
        val cla = cmd[0].toInt() and 255
        val ins = cmd[1].toInt() and 255
        var data = ByteArray(0)
        if (cmd.size > 5) {
            val n = cmd[4].toInt() and 255
            if (cmd.size != 5 + n && cmd.size != 6 + n) return Protocol.reply(Protocol.WRONG_LENGTH)
            data = cmd.copyOfRange(5, 5 + n)
        }
        if (cla == 0 && ins == 0xA4) {
            selected = data.contentEquals(Protocol.AID)
            return Protocol.reply(if (selected) Protocol.OK else Protocol.NOT_FOUND)
        }
        if (cla != 0x80) return Protocol.reply(Protocol.BAD_CLA)
        val me = id
        if (!selected || me == null) return Protocol.reply(Protocol.NOT_SELECTED)
        tick()
        return when (ins) {
            Protocol.INFO -> Protocol.reply(Protocol.OK, byteArrayOf(1) + me.cardId)
            Protocol.PUT -> Protocol.reply(put(me, data))
            Protocol.RESULT -> when (state) {
                State.LOCKED -> Protocol.reply(Protocol.LOCKED)
                State.WAITING -> Protocol.reply(Protocol.PENDING)
                State.APPROVED -> Protocol.reply(Protocol.OK, result!!)
                State.DECLINED -> Protocol.reply(Protocol.DECLINED)
                else -> Protocol.reply(Protocol.NO_REQUEST)
            }
            Protocol.CANCEL -> if (working) Protocol.reply(Protocol.BUSY) else {
                shown = null; result = null
                if (state != State.LOCKED) set(State.IDLE)
                Protocol.reply(Protocol.OK)
            }
            else -> Protocol.reply(Protocol.BAD_INS)
        }
    }

    private fun put(me: CardIdentity, data: ByteArray): Int {
        if (state == State.LOCKED) return Protocol.LOCKED
        if (state == State.WAITING || working) return Protocol.BUSY // never swap a request on screen
        if (data.size <= Protocol.SIG_LEN) return Protocol.BAD_DATA
        val bytes = data.copyOf(data.size - Protocol.SIG_LEN)
        if (!Protocol.verify(me.bankKey, data.copyOfRange(bytes.size, data.size), bytes)) return Protocol.BAD_BANK_SIG
        val r = Protocol.decodeRequest(bytes) ?: return Protocol.BAD_DATA
        if (!r.cardId.contentEquals(me.cardId)) return Protocol.BAD_DATA
        shown = Shown(bytes, r, clock()); result = null
        set(State.WAITING)
        return Protocol.OK
    }

    /** False until the request has been readable for a moment. */
    @Synchronized fun readyFor(s: Shown): Boolean { tick(); return state == State.WAITING && !working && shown === s && clock() - s.at >= settleMs }

    /**
     * Signs the request in [s]. [sign] returns a DER signature and may be slow, so it runs outside the lock.
     * The counter is stored first: a crash can waste a number but never reuse one.
     */
    fun approve(s: Shown, status: Int, sign: (ByteArray) -> ByteArray): Boolean {
        val me: CardIdentity
        synchronized(this) {
            if (!readyFor(s)) return false
            me = id!!; working = true
        }
        var out: ByteArray? = null
        try {
            val n = me.memory.counter + 1
            me.memory.save(n, 0, false)
            val body = Protocol.approvalBody(Protocol.sha256(s.bytes), n)
            val signed = body + me.hmac(body + status.toByte()).copyOf(16)
            out = signed + Protocol.derToRaw(sign(signed))
        } finally {
            synchronized(this) {
                working = false
                if (id === me && shown === s && state == State.WAITING && out != null) { result = out; set(State.APPROVED) }
            }
        }
        return true
    }

    @Synchronized fun decline() { if (state == State.WAITING && !working) { shown = null; set(State.DECLINED) } }

    @Synchronized fun wrongFinger() {
        val m = id?.memory ?: return
        if (state != State.WAITING) return
        val f = m.fails + 1
        m.save(m.counter, f, f >= 3)
        if (f >= 3) { shown = null; set(State.LOCKED) } else onChange()
    }
}
