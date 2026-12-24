# Signing Card for Android

Lab app for a payment card that shows what it signs. It handles no real cards or money.

- **Phone mode** plays the untrusted paying phone. It passes messages between the bank and the card, and can misbehave on purpose.
- **Card mode** plays the card, until the hardware exists. It shows the amount and payee and signs after a fingerprint or face match.

Needs Android 11 or later with a fingerprint or strong face unlock set up. Two phones need NFC. One phone can play both parts without it.

## Try it

1. On the PC, start the lab bank from the `_RFSAT-CreditCard` folder: `start-bank.cmd`. It needs Node.js 20 or later and prints the address and an admin token.
2. In **Card** mode press **Issue a new card** and enter the bank address and token. Issue the card again after each bank restart.
3. In **Phone** mode on the other phone, enter the bank address and press **Start payment**.
4. Hold the phones back to back. Separate them, read the card's screen and approve. Hold them together again to finish.

With one phone, press **Use the card on this phone** in place of each tap.

On Samsung phones, set NFC to **Standard** mode. Basic mode can stop a phone acting as a card.

## Build

GitHub Actions tests every push, then builds a signed release APK and a Google Play bundle (AAB), attached to the run. There is no debug build.

It needs the usual repository secrets: `KEYSTORE_BASE64`, `STORE_PASSWORD`, `KEY_ALIAS` and `KEY_PASSWORD`. Without them only the tests run.

`./gradlew :app:testReleaseUnitTest -PbankDir=<path to _RFSAT-CreditCard>` runs the same tests against the real lab bank.

The message format is described in `PROTOCOL.md` in the `_RFSAT-CreditCard` folder. `app/src/test/resources/vectors.json` is a copy of its sample messages.

## Limits

- Android doesn't say which finger matched, so press and hold **Approve** to act as the duress finger.
- Traffic to the bank is plain HTTP. Use a private network.
