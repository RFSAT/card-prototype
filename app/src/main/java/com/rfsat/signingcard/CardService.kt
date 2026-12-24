package com.rfsat.signingcard

import android.nfc.cardemulation.HostApduService
import android.os.Bundle

/** Answers another phone over NFC as if this phone were the card. */
class CardService : HostApduService() {
    override fun processCommandApdu(cmd: ByteArray, extras: Bundle?): ByteArray = (application as App).card.transmit(cmd)
    override fun onDeactivated(reason: Int) = (application as App).card.deselect()
}
