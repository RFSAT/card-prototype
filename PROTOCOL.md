# Card message format, version 1

Lab protocol for this prototype. It is not EMV and works with no real payment network.
Integers are big-endian. Signatures are ECDSA P-256 with SHA-256, as 64 raw bytes (r then s). Android's `Signature` class uses DER, so convert.

## Payment request (bank to card)

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | `CPP1` |
| 4 | 1 | Type `01` |
| 5 | 8 | Card id |
| 13 | 8 | Payment id |
| 21 | 16 | Random nonce |
| 37 | 4 | Amount in cents, not zero |
| 41 | 2 | ISO currency number, 978 for euro |
| 43 | 4 | Expiry, Unix seconds |
| 47 | 1 | Payee length, 1 to 32 |
| 48 | 1-32 | Payee, printable ASCII, no space at either end |
| end | 64 | Bank signature over everything before it |

ASCII only means a Greek name must be transliterated. It stops look-alike letters disguising a payee.

## Approval (card to bank), 121 bytes

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | `CPP1` |
| 4 | 1 | Type `02` |
| 5 | 32 | SHA-256 of the request, without the bank signature |
| 37 | 4 | Card counter, increases with every approval |
| 41 | 16 | Status tag: first 16 bytes of HMAC-SHA-256(shared key, bytes 0-40 then status) |
| 57 | 64 | Card signature over bytes 0-56 |

Status is `01` for the normal finger and `02` for the duress finger. The status itself is never sent. The bank tries both.

## NFC commands (ISO 7816 APDUs)

AID `F0434152445031`. All other commands use class `80`, P1 and P2 `00`.

| INS | Command | Reply data |
|---|---|---|
| `A4` (class `00`) | Select | none |
| `10` | Card info | `01`, card id |
| `20` | Put request with bank signature | none |
| `30` | Get result, poll about every 300 ms | approval |
| `40` | Cancel and clear the screen | none |

| Status | Meaning |
|---|---|
| `9000` | OK |
| `9001` | Waiting for a finger |
| `6901` | Busy, a request is already on screen |
| `6983` | Locked after three wrong fingers |
| `6984` | Bank signature is wrong |
| `6985` | Declined or timed out |
| `6986` | No request |
| `6A80` | Bad data or wrong card |
| `6999` | Not selected or not personalised |

## Rules the firmware must keep

1. Check the bank signature before showing anything.
2. Sign the hash of the exact bytes that were displayed.
3. Never replace a request on screen. Ignore fingers for the first second.
4. Store the new counter and the wrong-finger count in flash before continuing.
5. Clear the request after 60 seconds.

The bank checks expiry because the card has no clock.
`test/vectors.json` has fixed inputs and expected bytes. Its private keys are public, so never load them on a device.
