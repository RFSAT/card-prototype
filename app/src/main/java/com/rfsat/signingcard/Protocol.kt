package com.rfsat.signingcard

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/** Message format shared with the bank, the virtual card and the firmware. See PROTOCOL.md. */
object Protocol {
    val AID = "F0434152445031".unhex()
    private val MAGIC = "CPP1".toByteArray(Charsets.US_ASCII)
    const val SIG_LEN = 64
    const val APPROVAL_LEN = 121
    const val AMOUNT_OFFSET = 37
    private const val FIXED = 48

    const val INFO = 0x10
    const val PUT = 0x20
    const val RESULT = 0x30
    const val CANCEL = 0x40

    const val OK = 0x9000
    const val PENDING = 0x9001
    const val BUSY = 0x6901
    const val LOCKED = 0x6983
    const val BAD_BANK_SIG = 0x6984
    const val DECLINED = 0x6985
    const val NO_REQUEST = 0x6986
    const val BAD_DATA = 0x6A80
    const val NOT_SELECTED = 0x6999
    const val WRONG_LENGTH = 0x6700
    const val BAD_INS = 0x6D00
    const val BAD_CLA = 0x6E00
    const val NOT_FOUND = 0x6A82

    const val NORMAL = 1
    const val DURESS = 2

    class Request(val cardId: ByteArray, val txId: ByteArray, val amount: Long, val currency: Int, val expires: Long, val payee: String)

    fun validPayee(s: String) = s.length in 1..32 && s.all { it in ' '..'~' } && s.first() != ' ' && s.last() != ' '

    /** Returns null for anything that isn't exactly a valid request. */
    fun decodeRequest(b: ByteArray): Request? {
        if (b.size <= FIXED || !b.copyOf(4).contentEquals(MAGIC) || b[4].toInt() != 1) return null
        if (b.size != FIXED + (b[47].toInt() and 255)) return null
        val buf = ByteBuffer.wrap(b)
        val r = Request(
            b.copyOfRange(5, 13), b.copyOfRange(13, 21), buf.getInt(AMOUNT_OFFSET).toLong() and 0xFFFFFFFFL,
            buf.getShort(41).toInt() and 0xFFFF, buf.getInt(43).toLong() and 0xFFFFFFFFL,
            String(b, FIXED, b.size - FIXED, Charsets.ISO_8859_1),
        )
        return r.takeIf { it.amount > 0 && it.currency <= 999 && validPayee(it.payee) }
    }

    fun approvalBody(digest: ByteArray, counter: Int): ByteArray =
        ByteBuffer.allocate(41).put(MAGIC).put(2).put(digest).putInt(counter).array()

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    fun apdu(ins: Int, data: ByteArray = ByteArray(0)): ByteArray {
        require(data.size <= 255)
        val head = byteArrayOf(0x80.toByte(), ins.toByte(), 0, 0)
        return if (data.isEmpty()) head + 0 else head + data.size.toByte() + data + 0
    }
    val SELECT: ByteArray = byteArrayOf(0, 0xA4.toByte(), 4, 0, AID.size.toByte()) + AID + 0
    fun reply(sw: Int, data: ByteArray = ByteArray(0)) = data + byteArrayOf((sw shr 8).toByte(), sw.toByte())
    fun status(r: ByteArray) = if (r.size < 2) 0 else ((r[r.size - 2].toInt() and 255) shl 8) or (r[r.size - 1].toInt() and 255)
    fun payload(r: ByteArray): ByteArray = if (r.size < 2) ByteArray(0) else r.copyOf(r.size - 2)

    private val curve: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
    }

    /** 65-byte uncompressed point to key. Rejects points that are not on the curve. */
    fun publicKey(raw: ByteArray): PublicKey {
        require(raw.size == 65 && raw[0].toInt() == 4) { "bad public key" }
        val x = BigInteger(1, raw.copyOfRange(1, 33))
        val y = BigInteger(1, raw.copyOfRange(33, 65))
        val p = (curve.curve.field as java.security.spec.ECFieldFp).p
        require(x < p && y < p && (y * y - (x * x * x + curve.curve.a * x + curve.curve.b)).mod(p).signum() == 0) { "point not on curve" }
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), curve))
    }
    fun rawPublicKey(k: PublicKey): ByteArray = (k as ECPublicKey).w.let { byteArrayOf(4) + fixed(it.affineX) + fixed(it.affineY) }

    private fun fixed(n: BigInteger): ByteArray {
        val b = n.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
        require(b.size <= 32)
        return ByteArray(32 - b.size) + b
    }

    fun verify(key: PublicKey, rawSig: ByteArray, msg: ByteArray): Boolean = try {
        Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(msg); verify(rawToDer(rawSig)) }
    } catch (_: java.security.GeneralSecurityException) { false }

    /** Android signs in DER; the protocol carries r and s as 32 bytes each. */
    fun derToRaw(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0].toInt() == 0x30 && der[1].toInt() == der.size - 2) { "bad DER" }
        var at = 2
        fun next(): BigInteger {
            require(at + 2 <= der.size && der[at].toInt() == 2) { "bad DER" }
            val n = der[at + 1].toInt()
            require(n in 1..33 && at + 2 + n <= der.size) { "bad DER" }
            return BigInteger(der.copyOfRange(at + 2, at + 2 + n)).also { at += 2 + n }
        }
        val out = fixed(next()) + fixed(next())
        require(at == der.size) { "bad DER" }
        return out
    }
    fun rawToDer(raw: ByteArray): ByteArray {
        if (raw.size != SIG_LEN) throw java.security.SignatureException("bad length")
        val body = ByteArrayOutputStream()
        for (n in listOf(BigInteger(1, raw.copyOf(32)), BigInteger(1, raw.copyOfRange(32, 64)))) {
            val b = n.toByteArray(); body.write(2); body.write(b.size); body.write(b)
        }
        return byteArrayOf(0x30, body.size().toByte()) + body.toByteArray()
    }
}

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
fun String.unhex(): ByteArray {
    require(length % 2 == 0 && all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "bad hex" }
    return chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
fun euro(cents: Long): String = "€" + "%,d.%02d".format(java.util.Locale.ENGLISH, cents / 100, cents % 100)
