package com.rfsat.signingcard

import android.app.Application
import android.os.SystemClock

/** One card per phone, shared by the screen and the NFC service. */
class App : Application() {
    val vault by lazy { CardVault(this) }
    val card by lazy { CardEngine(SystemClock::elapsedRealtime).apply { load(runCatching { vault.identity() }.getOrNull()) } }
}
