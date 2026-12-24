# Signing card prototype

A simulated bank and a virtual payment card with its own screen and fingerprint sensor.
Lab software: it handles no real cards or money.

- **Try it:** open `web/card-prototype.html` in a browser. Nothing to install.
- **Run the tests:** `npm test` (Node.js 20 or later, no packages needed).
- **Run the bank server:** `npm start`, then open http://127.0.0.1:8080. It prints an admin token for issuing and freezing cards.
- **Let a phone reach the server:** set `HOST=0.0.0.0`. Traffic is unencrypted, so use a private lab network.
- **After changing `src/` or `web/page.html`:** `npm run build`.

The web page runs its own bank inside the browser and does not use the server. The server is for the Android app. It keeps everything in memory, so cards must be issued again after a restart.

| File | What it is |
|---|---|
| `PROTOCOL.md` | Message format for the app and firmware |
| `src/protocol.js` | Encoding, signatures, NFC commands |
| `src/bank.js` | Bank rules |
| `src/card.js` | Virtual card |
| `server/server.js` | Bank over HTTP |
| `test/vectors.json` | Known-good messages for checking other versions |

## Known limits

- The shared status key is sent to the card in clear when it is issued.
- Anyone who can reach the server can create a payment request. Only the card can approve one.
- Fingers are buttons here. Real sensor accuracy is not modelled.
