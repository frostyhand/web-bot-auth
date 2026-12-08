# Engine evaluation for cloudflare/web-bot-auth#207

Runs the same inputs through `http-message-sig` (the engine inside
web-bot-auth) and `fetch-message-signatures` 0.1.2.

## Setup

Check out these side by side, then build both and install here:

```
web-bot-auth/              cloudflare/web-bot-auth (npm ci && npm run build -ws)
fetch-message-signatures/  panva/fetch-message-signatures (npm ci && npm run build)
wba-207-eval/              this branch (npm install)
```

`HMS_PATH` pins the current engine to a built `http-message-sig` from main
(`packages/http-message-sig/dist/index.mjs`). Set it when the workspace package
has been switched to the fetch-message-signatures layer (branch
`eval/207-fms-engine`); without it the scripts use whatever `http-message-sig`
resolves to.

## Scripts

| Script | What it checks |
| --- | --- |
| `node rfc9421.mjs` | RFC 9421 Appendix B.2 to B.4 and Section 2.4 vectors, plus byte-exact B.2.5/B.2.6 signing |
| `node features.mjs` | 33 component cases: both sign with Ed25519, bytes compared, each output verified by both |
| `node wba.mjs` | Web Bot Auth vectors from `test/test_data` (`WBA_DATA=dir` for regenerated ones) |
| `node sf-corpus.mjs` | httpwg structured-field-tests through `structured-headers` and the new parser |
| `node fuzz.mjs [seed] [n]` | differential signing of random requests |
| `node edge.mjs` | hand-built Signature-Input edge cases |
| `node bench.mjs [n]` | µs per sign/verify, no-op crypto and Ed25519 |

Sizes were measured with esbuild (`--bundle --minify --format=esm`, then
`gzip -9`), aliasing `http-message-sig` to each engine.

Results are in the evaluation comment on cloudflare/web-bot-auth#207.
