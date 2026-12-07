# NTRU

Post-quantum tools for Solana.

**$NTRU CA:** `3Fs47ryFtjdUmT7LMrohavUeDG9trzz8ec81BkDjpump` · [pump.fun](https://pump.fun/coin/3Fs47ryFtjdUmT7LMrohavUeDG9trzz8ec81BkDjpump) · [ntruquant.com](https://ntruquant.com) · [@ntruquant](https://x.com/ntruquant)

- **Scanner.** Paste a wallet, token mint or program. NTRU reads it from chain and lists every key that can move, mint, freeze or upgrade it, and whether that key is a plain Ed25519 key (breakable by a large quantum computer), a PDA, or nothing. Also checks EVM nonces and Bitcoin address types. The CLI (and a self-hosted Node server) can also check whether a domain accepts the `X25519MLKEM768` TLS key exchange; the hosted Cloudflare build cannot choose TLS groups, so it skips that check.
- **PQ Vault (roadmap).** A SOL account controlled by a Falcon-512 key, built on the [Blueshift Vector](https://github.com/blueshift-gg/vector) program. The key is generated in your browser or CLI; a relayer pays fees but cannot alter what you signed. The program is built and tested in CI but not deployed yet, so keys and deposit addresses work today and transactions turn on after the devnet deploy.
- **Seal & Notarize.** Encrypt files to a Solana address with X-Wing (ML-KEM-768 + X25519), sign with Falcon-512 + ML-DSA-65 + SLH-DSA, and timestamp a SHA-256 on Solana mainnet with a Memo transaction from your own wallet.
- **MCP server and CLI.** The same features for agents (`/api/mcp`, JSON-RPC) and a single-file `ntru.mjs`.

Experimental, unaudited software. The Vector program has not been audited.

## Roadmap

- **Live:** scanner with signed receipts, X-Wing seal, Solana notarize, MCP server, CLI.
- **Next:** PQ Vault on devnet under NTRU's program ID `FTgBqQasgdET7v4YLpn7N54LBswuVYGiezAYaUPwxN7L`.
- **Later:** PQ Vault on mainnet, only after an outside review and with the upgrade authority locked.

## Run

```sh
npm install
npm run build
npm test
npm start            # http://127.0.0.1:4173
```

Environment:

| Variable | Purpose |
| --- | --- |
| `PORT`, `HOST` | listen address |
| `NTRU_PUBLIC_ORIGIN` | public URL, baked into the CLI as its default API |
| `NTRU_DATA_DIR` | where scans, key cards and the relayer key are stored (default `./data`) |
| `SOL_RPC_URL` | Solana mainnet RPC for the scanner |
| `NTRU_VECTOR_CLUSTER`, `NTRU_VECTOR_RPC`, `NTRU_VECTOR_PROGRAM_ID` | Vector deployment the vault uses |

## Vector program

`.github/workflows/vector-program.yml` builds Blueshift Vector at a pinned commit with only the program ID changed, records the binary hash, runs the upstream tests, and optionally deploys. It needs two repository secrets, `VECTOR_PROGRAM_KEYPAIR` and `DEPLOYER_KEYPAIR`, in `solana-keygen` JSON format.

## CLI

```sh
node ntru.mjs scan EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
node ntru.mjs keygen && node ntru.mjs vault   # key + deposit address; transactions after the devnet deploy
node ntru.mjs seal report.pdf --to <solana-address>
```

Run `node ntru.mjs` for all commands.

## License

MIT. `packages/vector-sdk` is Blueshift's MIT-licensed SDK; see its `LICENSE`.
