# netflix — CLCS signup flow analysis toolkit

Tools built from `dl/netflixregis.bin` (Firefox HAR of the Netflix `id-en`
signup flow, GraphQL CLCS state machine + ALE field encryption).

## Files

| Path | What it does |
|---|---|
| `har_analyze.py` | HAR explorer: `summary`, `endpoints`, `graphql`, `flow`, `search`, `dump`, `sensitive` |
| `netflix_flow.py` | Rebuilds and drives the 13-step GraphQL flow: `plan`, `dry`, `live` (with live `serverState`/`serverScreenUpdate` chaining) |
| `netflix_decode.py` | Offline decoder for ALE/JWE artifacts: `report`, `decrypt`, `selftest` |
| `ale-hook/hook-console.js` | Paste-in-DevTools-console WebCrypto hook (captures ALE RSA keypair + 16-byte session key) |
| `ale-hook/hook.js` + `manifest.json` | Same hook as a Firefox MV3 add-on (`world: MAIN`) |
| `ale-hook/collector.py` | Optional local collector on `127.0.0.1:8765/ale` that saves `ale-capture.json` |
| `dl/netflixregis.bin` | Source HAR capture (25 MB, 340 entries, 13 GraphQL calls) |

## Quick start

```bash
# 1. inspect the flow
python3 har_analyze.py dl/netflixregis.bin summary
python3 har_analyze.py dl/netflixregis.bin flow
python3 netflix_flow.py  dl/netflixregis.bin plan
python3 netflix_flow.py  dl/netflixregis.bin dry

# 2. decode artifact layers (JWE headers, provision metadata, protobuf states)
python3 netflix_decode.py dl/netflixregis.bin report

# 3. capture the runtime ALE key in the browser (console only, no add-on)
#    open https://www.netflix.com/id-en/ -> DevTools console -> paste ale-hook/hook-console.js
#    walk the signup flow, then in console: __ale_download()
python3 netflix_decode.py dl/netflixregis.bin decrypt --capture ale-capture.json
```

## Flow summary (from the HAR)

```
#37  MembershipStatus
#89  CLCSWebInitSignup             fields: flwssn, email, recaptcha*
#148 CLCSScreenUpdate              <- #89
#152 CLCSScreenUpdate              <- #148
#157 AleProvision                  RSA-OAEP-2048 ephemeral keypair, wrappedkey + token
#194 CLCSScreenUpdate              fields: email, password (JWE dir/A128GCM, kid n9vd2apPDZ0)
#197 CLCSPreloadScreens            <- #194 preload state
#226 CLCSSendFeedback              node=PLAN_SELECTION
#237 CLCSScreenUpdate              field: planChoice -> PAYMENT_PICKER
#268 CLCSScreenUpdate              <- #237
#310 CLCSScreenUpdate              field: encryptedCard (legacy RSA-OAEP-SHA1 to Netflix key, AID=2)
#312 AleProvisionMopEncryption     MOP key, kid rR2P0URkC0E
#314 CLCSScreenUpdate              <- #268 + #310 effect poll
```

Crypto notes and decode verdicts are documented at the top of `netflix_decode.py`
and printed by `netflix_decode.py HAR report`.

## Notes

- `har_analyze.py` and `netflix_decode.py` need only the Python stdlib, except
  `netflix_decode.py decrypt/selftest` which require `cryptography`.
- `netflix_flow.py live` hits the real endpoint using cookies from the HAR and
  live-chains state values; use `--stop-at-op` to stop early.
- Captured HAR contains session cookies and personal data — keep the repo private.
