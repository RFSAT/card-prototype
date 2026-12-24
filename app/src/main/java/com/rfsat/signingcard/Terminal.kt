package com.rfsat.signingcard

import java.io.IOException
import java.nio.ByteBuffer

/** What the untrusted phone does with one payment. Each contact with the card moves it on one step. */
class Terminal(private val bank: BankClient, private val payee: String, private val shown: Long, private val attack: Attack) {
    enum class Attack { HONEST, ALTER, LIE, REPLAY, MOVE }
    enum class Kind { WAIT, GOOD, STOPPED, ATTACK_WORKED, FAILED }

    /** WAIT means the payment is still open. [poll]: keep asking while the card is in range. */
    class Step(val kind: Kind, val title: String, val detail: String, val poll: Boolean = false) { val done get() = kind != Kind.WAIT }

    private val asked = if (attack == Attack.ALTER || attack == Attack.LIE) shown * 10 else shown
    private var payment: BankClient.Payment? = null
    private var sent = false
    private var submitted = false

    /** Throws IOException if contact with the card is lost; the next contact carries on. */
    @Synchronized fun contact(card: (ByteArray) -> ByteArray): Step {
        try {
            if (Protocol.status(card(Protocol.SELECT)) != Protocol.OK) return wait("Not a signing card", "Hold a phone in Card mode against this one.")
            val info = card(Protocol.apdu(Protocol.INFO))
            if (Protocol.status(info) != Protocol.OK || info.size != 11) return wait("Card not issued", "Issue the card in Card mode first.")
            val p = payment ?: bank.create(info.copyOfRange(1, 9), if (attack == Attack.ALTER) shown else asked, payee).also { payment = it }
            val digest = Protocol.sha256(p.request.copyOf(p.request.size - Protocol.SIG_LEN))
            val r = card(Protocol.apdu(Protocol.RESULT))
            val sw = Protocol.status(r)
            if (sw == Protocol.LOCKED) return Step(Kind.STOPPED, "Card locked", "Three wrong fingers. The card must be issued again.")
            if (sw == Protocol.OK && r.size == Protocol.APPROVAL_LEN + 2 && r.copyOfRange(5, 37).contentEquals(digest)) {
                val done = submit(p, Protocol.payload(r))
                try { card(Protocol.apdu(Protocol.CANCEL)) } catch (_: IOException) {} // the card also clears itself on the next payment
                return done
            }
            if (sent && sw == Protocol.PENDING) return wait("Waiting for approval", "Read the card’s screen and approve there. Then tap again.", true)
            if (sent && sw == Protocol.DECLINED) {
                card(Protocol.apdu(Protocol.CANCEL))
                return if (attack == Attack.LIE) Step(Kind.STOPPED, "Declined", "You caught it: this phone showed ${euro(shown)}, the card ${euro(asked)}.")
                else Step(Kind.STOPPED, "Declined", "The card declined or timed out. Nothing was signed.")
            }
            card(Protocol.apdu(Protocol.CANCEL)) // clear anything left from an earlier payment
            val req = p.request.copyOf()
            if (attack == Attack.ALTER) ByteBuffer.wrap(req).putInt(Protocol.AMOUNT_OFFSET, asked.toInt())
            return when (val s = Protocol.status(card(Protocol.apdu(Protocol.PUT, req)))) {
                Protocol.OK -> { sent = true; wait("Sent to the card", "Read the card’s screen and approve there. Then tap again.", true) }
                Protocol.BAD_BANK_SIG -> if (attack == Attack.ALTER) Step(Kind.STOPPED, "Blocked by the card", "This phone changed the amount to ${euro(asked)}. The bank’s signature no longer matched.")
                    else Step(Kind.FAILED, "Refused by the card", "It was issued by another bank run. Issue the card again.")
                else -> Step(Kind.FAILED, "Refused by the card", "Status %04X.".format(s))
            }
        } catch (e: BankException) {
            if (e.code == "unreachable") return wait("Bank not reachable", "Check the address and Wi-Fi, then tap again.")
            return Step(if (e.code == "approval_is_for_another_payment") Kind.STOPPED else Kind.FAILED, "Refused by the bank", explain(e.code))
        }
    }

    private fun submit(p: BankClient.Payment, approval: ByteArray): Step {
        if (attack == Attack.MOVE) {
            val other = bank.create(p.request.copyOfRange(5, 13), 50_000, "Attacker")
            bank.submit(other.id, approval)
            return Step(Kind.ATTACK_WORKED, "The attack worked", "The bank accepted the approval for another payment.")
        }
        try { val retry = submitted; submitted = true
            // A lost reply looks like a failure although the bank has paid, so ask before sending again.
            if (!retry || bank.state(p.id) != "paid") bank.submit(p.id, approval)
        } catch (e: BankException) { if (e.code != "already_used" || bank.state(p.id) != "paid") throw e }
        return when (attack) {
            Attack.REPLAY -> try { bank.submit(p.id, approval); Step(Kind.ATTACK_WORKED, "The attack worked", "The bank paid twice.") }
                catch (e: BankException) { if (e.code == "already_used") Step(Kind.STOPPED, "Second copy refused", "The bank paid ${euro(shown)} once and refused the repeat.") else throw e }
            Attack.LIE -> Step(Kind.ATTACK_WORKED, "The attack worked", "This phone showed ${euro(shown)}, but you approved ${euro(asked)} on the card.")
            else -> Step(Kind.GOOD, "Paid", "${euro(shown)} to $payee.")
        }
    }
    private fun wait(t: String, d: String, poll: Boolean = false) = Step(Kind.WAIT, t, d, poll)

    companion object {
        fun explain(code: String) = when (code) {
            "approval_is_for_another_payment" -> "The approval is tied to the payment you saw, so it can’t be used for another."
            "expired" -> "The approval came after the two-minute limit."
            "card_frozen" -> "The card is frozen."
            "unknown_card" -> "The bank doesn’t know this card. Issue it again, which is needed after each server restart."
            "insufficient_funds" -> "The balance is too low."
            "over_limit" -> "The limit is €1,000 per payment."
            "bad_payee" -> "Use plain Latin letters, digits and punctuation, up to 32 characters."
            "admin_token_required" -> "The admin token is wrong. The server prints it when it starts."
            "bad_address" -> "The bank address is not valid."
            "unreachable" -> "The bank can’t be reached. Check the address and Wi-Fi."
            else -> "Reason: ${code.replace('_', ' ')}."
        }
        /** "25", "25.5" or "25,50" to cents; null if it isn't an amount. */
        fun cents(s: String): Long? = Regex("""(\d{1,6})(?:[.,](\d{1,2}))?""").matchEntire(s.trim())
            ?.let { it.groupValues[1].toLong() * 100 + it.groupValues[2].padEnd(2, '0').toLong() }?.takeIf { it > 0 }
    }
}
