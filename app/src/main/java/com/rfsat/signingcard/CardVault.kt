package com.rfsat.signingcard

import android.annotation.SuppressLint
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * Keeps the card's keys in the phone's security hardware. The signing key works only
 * straight after a strong biometric match, once per match, and cannot be read out.
 */
class CardVault(context: Context) : CardMemory {
    private val prefs = context.getSharedPreferences("card", Context.MODE_PRIVATE)
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override val counter get() = prefs.getInt("counter", 0)
    override val fails get() = prefs.getInt("fails", 0)
    override val locked get() = prefs.getBoolean("locked", false)

    @SuppressLint("ApplySharedPref") // must be on storage before the card signs
    override fun save(counter: Int, fails: Int, locked: Boolean) {
        check(prefs.edit().putInt("counter", counter).putInt("fails", fails).putBoolean("locked", locked).commit()) { "Could not store the counter" }
    }

    fun identity(): CardIdentity? {
        val name = prefs.getString("name", null) ?: return null
        val mac = store.getKey("mac_$name", null) as? SecretKey ?: return null
        if (!store.containsAlias("sign_$name")) return null
        return CardIdentity(prefs.getString("cardId", "")!!.unhex(), Protocol.publicKey(prefs.getString("bankKey", "")!!.unhex()), this) { msg ->
            Mac.getInstance("HmacSHA256").run { init(mac); doFinal(msg) }
        }
    }

    /** Throws KeyPermanentlyInvalidatedException if fingerprints were added since the card was issued. */
    fun signer(): Signature = Signature.getInstance("SHA256withECDSA").apply {
        initSign(store.getKey("sign_" + prefs.getString("name", ""), null) as PrivateKey)
    }

    /** Makes a new key, registers it with the bank and only then replaces the old card. */
    @SuppressLint("ApplySharedPref")
    fun issue(bank: BankClient, token: String) {
        val name = System.currentTimeMillis().toString()
        try {
            val pub = try { generate(name, true) } catch (_: StrongBoxUnavailableException) { generate(name, false) }
            val card = bank.issue(Protocol.rawPublicKey(pub), token)
            Protocol.publicKey(card.bankKey) // refuse a bad key now rather than later
            store.setEntry("mac_$name", KeyStore.SecretKeyEntry(SecretKeySpec(card.macKey, "HmacSHA256")), KeyProtection.Builder(KeyProperties.PURPOSE_SIGN).build())
            check(prefs.edit().clear().putString("name", name).putString("cardId", card.cardId.hex()).putString("bankKey", card.bankKey.hex()).commit())
        } finally {
            val keep = prefs.getString("name", "")
            store.aliases().toList().filter { !it.endsWith("_$keep") }.forEach { store.deleteEntry(it) }
        }
    }

    private fun generate(name: String, strongBox: Boolean) = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
        initialize(
            KeyGenParameterSpec.Builder("sign_$name", KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build(),
        )
        generateKeyPair().public
    }
}
