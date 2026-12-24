package com.rfsat.signingcard

import android.content.ComponentName
import android.content.Context
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.cardemulation.CardEmulation
import android.nfc.tech.IsoDep
import android.os.Bundle
import android.os.CancellationSignal
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.view.View
import android.widget.ArrayAdapter
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.rfsat.signingcard.databinding.ActivityMainBinding
import com.rfsat.signingcard.databinding.DialogIssueBinding
import java.io.IOException
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private lateinit var ui: ActivityMainBinding
    private val app get() = application as App
    private val card get() = app.card
    private val prefs by lazy { getSharedPreferences("phone", Context.MODE_PRIVATE) }
    private val work = Executors.newSingleThreadExecutor()
    private val nfc: NfcAdapter? by lazy { NfcAdapter.getDefaultAdapter(this) }
    @Volatile private var terminal: Terminal? = null
    private var prompt: CancellationSignal? = null
    private var resumed = false
    private val cardMode get() = ui.mode.checkedButtonId == R.id.modeCard
    private val tick = object : Runnable { override fun run() { card.tick(); drawCard(); ui.root.postDelayed(this, 500) } }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        ui = ActivityMainBinding.inflate(layoutInflater)
        setContentView(ui.root)
        ViewCompat.setOnApplyWindowInsetsListener(ui.root) { v, i ->
            val b = i.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            v.setPadding(b.left, b.top, b.right, b.bottom); WindowInsetsCompat.CONSUMED
        }
        ui.attack.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, resources.getStringArray(R.array.attacks))
        ui.address.setText(prefs.getString("address", ""))
        ui.mode.check(if (prefs.getBoolean("cardMode", false)) R.id.modeCard else R.id.modePhone)
        ui.mode.addOnButtonCheckedListener { _, _, on -> if (on) { prefs.edit().putBoolean("cardMode", cardMode).apply(); showMode() } }
        ui.pay.setOnClickListener { start() }
        ui.sameCard.setOnClickListener { useOwnCard() }
        ui.approve.setOnClickListener { approve(Protocol.NORMAL) }
        ui.approve.setOnLongClickListener { approve(Protocol.DURESS); true }
        ui.decline.setOnClickListener { card.decline() }
        ui.issue.setOnClickListener { askIssue() }
        card.onChange = { runOnUiThread { drawCard() } }
        showMode()
    }
    override fun onResume() { super.onResume(); resumed = true; showMode(); ui.root.post(tick) }
    override fun onPause() {
        resumed = false; ui.root.removeCallbacks(tick)
        nfc?.let { it.disableReaderMode(this); CardEmulation.getInstance(it).unsetPreferredService(this) }
        super.onPause()
    }
    override fun onDestroy() { card.onChange = {}; work.shutdown(); super.onDestroy() }

    private fun showMode() {
        ui.phonePanel.visibility = if (cardMode) View.GONE else View.VISIBLE
        ui.cardPanel.visibility = if (cardMode) View.VISIBLE else View.GONE
        ui.nfcNote.visibility = if (nfc?.isEnabled == true) View.GONE else View.VISIBLE
        ui.nfcNote.setText(if (nfc == null) R.string.no_nfc else R.string.nfc_off)
        updateNfc(); drawCard()
    }

    /** Phone mode reads cards only while a payment is open. Card mode answers readers. */
    private fun updateNfc() {
        val a = nfc ?: return
        if (!resumed) return
        val cards = CardEmulation.getInstance(a)
        if (cardMode) { a.disableReaderMode(this); cards.setPreferredService(this, ComponentName(this, CardService::class.java)) }
        else {
            cards.unsetPreferredService(this)
            if (terminal != null) a.enableReaderMode(this, ::onTag, NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null)
            else a.disableReaderMode(this)
        }
    }

    // ---- Phone mode ----
    private fun start() {
        val amount = Terminal.cents(ui.amount.text.toString())
        val payee = ui.payee.text.toString().trim()
        val address = ui.address.text.toString().trim()
        when {
            address.isEmpty() -> return say(getString(R.string.need_address), "")
            !Protocol.validPayee(payee) -> return say(getString(R.string.check_payee), Terminal.explain("bad_payee"))
            amount == null -> return say(getString(R.string.check_amount), getString(R.string.amount_help))
        }
        prefs.edit().putString("address", address).apply()
        terminal = Terminal(BankClient(address), payee, amount, Terminal.Attack.entries[ui.attack.selectedItemPosition])
        say(getString(R.string.pay_line, euro(amount), payee), getString(R.string.hold_card))
        ui.sameCard.isEnabled = true
        updateNfc()
    }
    private fun say(title: String, detail: String) { ui.result.text = title; ui.detail.text = detail }

    private fun show(t: Terminal, s: Terminal.Step) = runOnUiThread {
        if (terminal !== t) return@runOnUiThread
        say(s.title, s.detail)
        if (s.done) { terminal = null; ui.sameCard.isEnabled = false; updateNfc() }
    }

    /** Runs on an NFC thread for as long as the card stays in range. */
    private fun onTag(tag: Tag) {
        val t = terminal ?: return
        val iso = IsoDep.get(tag) ?: return
        try {
            iso.use {
                it.connect(); it.timeout = 3000
                while (terminal === t) {
                    val s = t.contact(it::transceive)
                    show(t, s)
                    if (s.done || !s.poll) return
                    Thread.sleep(300)
                }
            }
        } catch (_: IOException) { // moved away: the message on screen already says to tap again
        } catch (_: SecurityException) { // the tag object went out of date
        }
    }

    /** Lets one phone play both parts, without NFC. */
    private fun useOwnCard() {
        val t = terminal ?: return
        ui.sameCard.isEnabled = false
        work.execute {
            val s = try { t.contact(card::transmit) } finally { card.deselect() }
            show(t, s)
            runOnUiThread { if (terminal === t) { ui.sameCard.isEnabled = true; if (s.poll) say(s.title, getString(R.string.switch_to_card)) } }
        }
    }

    // ---- Card mode ----
    private fun drawCard() {
        val s = card.shown
        val r = s?.request
        val wait = card.state == CardEngine.State.WAITING
        val (a, b, c) = when (card.state) {
            CardEngine.State.BLANK -> Triple(getString(R.string.card_blank), "", getString(R.string.card_blank_help))
            CardEngine.State.IDLE -> Triple(getString(R.string.card_ready), "", getString(R.string.card_ready_help))
            CardEngine.State.WAITING -> Triple(getString(R.string.card_approve), r?.let { euro(it.amount) } ?: "", r?.let { getString(R.string.card_to, it.payee) } ?: "")
            CardEngine.State.APPROVED -> Triple(getString(R.string.card_approved), r?.let { euro(it.amount) } ?: "", getString(R.string.card_tap_again))
            CardEngine.State.DECLINED -> Triple(getString(R.string.card_declined), "", getString(R.string.card_nothing))
            CardEngine.State.LOCKED -> Triple(getString(R.string.card_locked), "", getString(R.string.card_locked_help))
        }
        for ((v, t) in listOf(ui.line1 to a, ui.line2 to b, ui.line3 to c)) if (v.text.toString() != t) v.text = t
        ui.approve.isEnabled = s != null && card.readyFor(s) && prompt == null
        ui.decline.isEnabled = wait
        ui.fails.text = if (wait && card.fails > 0) getString(R.string.tries_left, 3 - card.fails) else ""
        if (!wait) { prompt?.cancel() }
    }

    private fun approve(status: Int) {
        val s = card.shown ?: return
        if (prompt != null || !card.readyFor(s)) return
        val signer = try { app.vault.signer() } catch (_: KeyPermanentlyInvalidatedException) { return alert(R.string.key_gone) } catch (e: Exception) { return alert(R.string.key_error, e) }
        val cancel = CancellationSignal().also { prompt = it }
        val stop = { if (prompt === cancel) { prompt = null; drawCard() } }
        // Same words for the normal and the duress approval.
        BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.prompt_title, euro(s.request.amount)))
            .setSubtitle(getString(R.string.card_to, s.request.payee))
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setNegativeButton(getString(R.string.cancel), mainExecutor) { _, _ -> stop() }
            .build()
            .authenticate(BiometricPrompt.CryptoObject(signer), cancel, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    val key = r.cryptoObject?.signature ?: return stop()
                    work.execute {
                        val e = runCatching { card.approve(s, status) { key.update(it); key.sign() } }.exceptionOrNull()
                        runOnUiThread { stop(); if (e != null) alert(R.string.key_error, e) }
                    }
                }
                override fun onAuthenticationFailed() = card.wrongFinger()
                override fun onAuthenticationError(code: Int, text: CharSequence) {
                    stop()
                    if (code != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && code != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) ui.fails.text = text
                }
            })
    }

    private fun askIssue() {
        val d = DialogIssueBinding.inflate(layoutInflater)
        d.address.setText(ui.address.text)
        MaterialAlertDialogBuilder(this).setTitle(R.string.issue_title).setView(d.root).setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.issue_go) { _, _ ->
                val address = d.address.text.toString().trim()
                val token = d.token.text.toString()
                ui.address.setText(address); prefs.edit().putString("address", address).apply()
                ui.issue.isEnabled = false
                work.execute {
                    val e = runCatching { app.vault.issue(BankClient(address), token); card.load(app.vault.identity()) }.exceptionOrNull()
                    runOnUiThread {
                        ui.issue.isEnabled = true
                        when {
                            e is BankException -> message(Terminal.explain(e.code))
                            e != null && generateSequence(e) { it.cause }.any { it.message?.contains("enrolled", true) == true } -> alert(R.string.need_finger)
                            e != null -> alert(R.string.key_error, e)
                        }
                    }
                }
            }.show()
    }
    private fun alert(text: Int, e: Throwable? = null) = message(getString(text) + (e?.message?.let { "\n\n$it" } ?: ""))
    private fun message(text: String) { if (!isFinishing && !isDestroyed) MaterialAlertDialogBuilder(this).setMessage(text).setPositiveButton(android.R.string.ok, null).show() }
}
