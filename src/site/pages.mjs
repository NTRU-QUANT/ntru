// Static page templates. Every number on these pages is filled in by
// app.bundle.js from /api/state; nothing here is a hardcoded statistic.

const VECTOR_COMMIT = '4b31a5dab4fe52555e84c19fc89f53c31f3a1c5a';
const VECTOR_REPO_URL = `https://github.com/blueshift-gg/vector/tree/${VECTOR_COMMIT}`;

const NAV = [
  { href: '/', id: 'scan', label: 'Scanner' },
  { href: '/vault', id: 'vault', label: 'PQ Vault' },
  { href: '/seal', id: 'seal', label: 'Seal & Notarize' },
  { href: '/agents', id: 'agents', label: 'MCP & CLI' },
  { href: '/security', id: 'security', label: 'How it works' }
];

export function layout({ title, active, body, githubUrl, tokenCa }) {
  const caBar = tokenCa
    ? `<div class="ca-strip"><div class="wrap ca-row"><span class="kicker-tag">$NTRU CA</span><code id="token-ca">${tokenCa}</code><button type="button" class="btn-xs" data-copy="${tokenCa}">Copy</button><a href="https://pump.fun/coin/${tokenCa}" target="_blank" rel="noopener">pump.fun</a><a href="https://solscan.io/token/${tokenCa}" target="_blank" rel="noopener">Solscan</a></div></div>`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${title}</title>
  <meta name="description" content="NTRU: see which Solana keys a quantum computer could break, get every scan signed with Falcon-512, and seal files to any Solana address with post-quantum encryption.">
  <link rel="stylesheet" href="/style.css">
  <link rel="icon" type="image/png" href="/logo.png">
  <meta property="og:title" content="${title}">
  <meta property="og:image" content="/logo.png">
  <meta name="twitter:card" content="summary">
  <meta name="twitter:site" content="@ntruquant">
</head>
<body data-page="${active}">
  <header class="site-header">
    <div class="wrap nav-bar">
      <a href="/" class="brand-mark"><img src="/logo.png" alt="" width="30" height="30" style="border-radius:50%;"><span>NTRU</span><span class="brand-sub">$NTRU</span></a>
      <nav class="nav-links">
        ${NAV.map((n) => `<a href="${n.href}" class="${active === n.id ? 'active' : ''}">${n.label}</a>`).join('')}
      </nav>
      <div class="nav-meta"><button type="button" id="btn-wallet" class="key-pill">Connect wallet</button></div>
    </div>
  </header>
  ${caBar}
  <div class="telemetry-strip">
    <div class="wrap telemetry-row">
      <div><span class="dot-live"></span><strong>VECTOR:</strong> <span id="stat-vector">checking…</span></div>
      <div class="telemetry-item">Scans <strong id="stat-scans">–</strong></div>
      <div class="telemetry-item">Key cards <strong id="stat-keycards">–</strong></div>
      <div class="telemetry-item">NtruBook <strong id="stat-ntrubook">–</strong></div>
      <div class="telemetry-item">Vector txs <strong id="stat-vectortx">–</strong></div>
    </div>
  </div>

  <main>${body}</main>

  <footer class="footer wrap">
    <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:16px;">
      <div><strong>NTRU</strong> · post-quantum tools for Solana. Experimental, unaudited software. $NTRU is the project token; it carries no protocol rights or revenue share.</div>
      <div style="font-family:var(--font-mono);font-size:12px;display:flex;gap:14px;">
        <a href="/agents">MCP endpoint</a>
        <a href="/ntru.mjs" style="color:var(--safe);">ntru.mjs CLI</a>
        ${githubUrl ? `<a href="${githubUrl}">GitHub</a>` : ''}
      </div>
    </div>
  </footer>
  <script src="/app.bundle.js"></script>
</body>
</html>`;
}

const CHIPS = [
  ['EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 'USDC'],
  ['Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', 'USDT'],
  ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4', 'Jupiter v6'],
  ['6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P', 'pump.fun program'],
  ['So11111111111111111111111111111111111111112', 'Wrapped SOL']
];

export const SCANNER = `
<section class="hero-section">
  <div class="wrap">
    <div class="kicker">SOLANA QUANTUM EXPOSURE</div>
    <h1 class="hero-title">On Solana, your address is your public key.</h1>
    <p class="hero-lead">A large enough quantum computer could turn a Solana public key into its private key. Paste a wallet, a token mint or a program: NTRU reads it from chain and shows every key that can move it, mint it, freeze it or upgrade it.</p>
    <div class="panel">
      <form id="scan-form" class="input-row">
        <input type="text" id="scan-target-input" placeholder="Solana address, token mint, program, 0x address or bc1 address" autocomplete="off" spellcheck="false">
        <button type="submit" class="btn-primary">Scan</button>
      </form>
      <div class="chip-row">
        <button type="button" class="chip" id="chip-my-wallet" hidden>My wallet</button>
        ${CHIPS.map(([t, l]) => `<button type="button" class="chip" data-scan-chip="${t}">${l}</button>`).join('')}
      </div>
      <div id="scan-result-container"></div>
    </div>
  </div>
</section>

<section class="section-block">
  <div class="wrap">
    <div class="panel">
      <div class="panel-head">
        <div><span class="kicker-tag">EVERY SCAN IS SIGNED WITH FALCON-512 + ML-DSA-65</span><h3 class="panel-title">Recent scans</h3></div>
        <div class="chip-row" style="margin-bottom:0;">
          <button type="button" class="chip active" data-lb-tab="recent">Recent</button>
          <button type="button" class="chip" data-lb-tab="exposed">Most exposed</button>
          <button type="button" class="chip" data-lb-tab="cleanest">Least exposed</button>
        </div>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>Score</th><th>Target</th><th>What it is</th><th>Verdict</th><th></th></tr></thead>
        <tbody id="public-scans-tbody"><tr><td colspan="5" class="dim-note">Loading…</td></tr></tbody>
      </table></div>
    </div>

    <div class="two-col" style="margin-top:20px;">
      <a class="panel" href="/vault">
        <span class="kicker-tag">PQ VAULT · ROADMAP</span>
        <h3 class="panel-title">A SOL account only a Falcon-512 key can spend</h3>
        <p class="dim-note">Next on the roadmap. The program is built and tested in CI; the devnet deploy is next. You can already generate your key and see your deposit address.</p>
      </a>
      <a class="panel" href="/seal">
        <span class="kicker-tag">SEAL &amp; NOTARIZE</span>
        <h3 class="panel-title">Send a file to a Solana address, encrypted with ML-KEM</h3>
        <p class="dim-note">X-Wing (ML-KEM-768 + X25519) encryption in the browser, and SHA-256 timestamps written to Solana by your own wallet.</p>
      </a>
    </div>

    <div class="panel" style="margin-top:20px;">
      <span class="kicker-tag">ROADMAP</span>
      <h3 class="panel-title">What works now and what comes next</h3>
      <div class="kv-grid">
        <div><strong>Live</strong> · Quantum exposure scanner, signed scan receipts, X-Wing seal, Solana notarize, MCP server, CLI</div>
        <div><strong>Next</strong> · PQ Vault on devnet: Blueshift Vector under NTRU's program ID <code>FTgBqQ…xN7L</code>, already built and tested in CI</div>
        <div><strong>Later</strong> · PQ Vault on mainnet, only after an outside review and with the upgrade authority locked</div>
      </div>
    </div>
  </div>
</section>`;

export const VAULT = `
<section class="section-block">
  <div class="wrap">
    <div class="section-head">
      <div class="kicker">POST-QUANTUM VAULT · VECTOR PROGRAM</div>
      <h2 class="section-title">Hold SOL behind a Falcon-512 signature</h2>
      <p class="section-sub">The <a href="${VECTOR_REPO_URL}" style="text-decoration:underline;">Blueshift Vector</a> program lets a Solana account be controlled by a post-quantum key. NTRU builds it from the pinned upstream source under its own program ID and gives you a browser key, a deposit address, and a relayer that pays fees. The relayer cannot change what you signed: the signature covers every instruction.</p>
      <p class="section-sub"><strong>Roadmap:</strong> the program is built and tested in CI, and the devnet deploy is the next step. Until then you can create and export your key and see your deposit address; creating the account and sending transactions turn on once the program is live.</p>
    </div>

    <div id="vector-status-box" class="loading-box">Checking the Vector program…</div>

    <div class="two-col" style="margin-top:20px;">
      <div class="panel">
        <span class="kicker-tag">1 · YOUR KEY (IN THIS BROWSER)</span>
        <h3 class="panel-title">Falcon-512 key</h3>
        <div class="kv-grid" id="vault-key-box"></div>
        <div class="chip-row" style="margin-top:14px;">
          <button type="button" class="btn-sm" id="btn-vault-export">Export key file</button>
          <label class="btn-sm" style="cursor:pointer;">Import key file<input type="file" id="vault-import" accept=".json" hidden></label>
          <button type="button" class="btn-sm" id="btn-vault-new">New key</button>
        </div>
        <p class="dim-note" style="margin-top:10px;">The secret key lives in this browser's local storage. Export it: if you clear the browser without a backup, SOL in the vault is gone.</p>
      </div>

      <div class="panel">
        <span class="kicker-tag">2 · YOUR ACCOUNT (ONCHAIN)</span>
        <h3 class="panel-title">Vector account</h3>
        <div class="kv-grid" id="vault-account-box"><div class="dim-note">Loading…</div></div>
        <div class="chip-row" style="margin-top:14px;">
          <button type="button" class="btn-primary" id="btn-vault-init">Create account</button>
          <button type="button" class="btn-sm" id="btn-vault-refresh">Refresh</button>
        </div>
      </div>
    </div>

    <div class="two-col" style="margin-top:20px;">
      <div class="panel">
        <span class="kicker-tag">3 · SIGN WITH FALCON-512</span>
        <h3 class="panel-title">Withdraw SOL</h3>
        <div class="input-row"><input type="text" id="vault-withdraw-to" placeholder="Destination Solana address"></div>
        <div class="input-row" style="margin-top:8px;"><input type="number" id="vault-withdraw-sol" placeholder="Amount in SOL" step="0.001" min="0"><button type="button" class="btn-primary" id="btn-vault-withdraw">Sign &amp; send</button></div>
        <div class="chip-row" style="margin-top:10px;"><button type="button" class="btn-sm" id="btn-vault-ping">Send a signed memo instead</button></div>
        <div id="vault-tx-output" style="margin-top:12px;"></div>
      </div>
      <div class="panel">
        <span class="kicker-tag">LIVE · FROM THE RELAYER</span>
        <h3 class="panel-title">Recent Vector transactions</h3>
        <div class="table-wrap"><table>
          <thead><tr><th>Type</th><th>Account</th><th>Memo</th><th>Tx</th></tr></thead>
          <tbody id="vector-activity-tbody"><tr><td colspan="4" class="dim-note">No transactions yet.</td></tr></tbody>
        </table></div>
      </div>
    </div>
  </div>
</section>`;

export const SEAL = `
<section class="section-block">
  <div class="wrap">
    <div class="section-head">
      <div class="kicker">SEAL · SIGN · NOTARIZE</div>
      <h2 class="section-title">Encrypt to a Solana address. Timestamp on Solana.</h2>
      <p class="section-sub">Your NTRU identity (X-Wing, Falcon-512, ML-DSA-65 and SLH-DSA keys) is derived in this browser from one 32-byte seed. Publish its public key card under your wallet, and anyone can seal files to your Solana address.</p>
    </div>

    <div class="two-col">
      <div class="panel">
        <span class="kicker-tag">YOUR IDENTITY</span>
        <h3 class="panel-title">Key card</h3>
        <div class="kv-grid" id="identity-box"></div>
        <div class="chip-row" style="margin-top:14px;">
          <button type="button" class="btn-primary" id="btn-publish-keycard">Publish under my wallet</button>
          <button type="button" class="btn-sm" id="btn-identity-export">Export seed (passphrase)</button>
          <label class="btn-sm" style="cursor:pointer;">Import seed<input type="file" id="identity-import" accept=".json" hidden></label>
        </div>
        <div id="keycard-output" style="margin-top:10px;"></div>
      </div>

      <div class="panel">
        <span class="kicker-tag">SEAL</span>
        <h3 class="panel-title">Seal a message or file</h3>
        <div class="input-row"><input type="text" id="seal-recipient" placeholder="Recipient Solana address (with a published key card), or leave empty for yourself"></div>
        <textarea id="seal-plaintext" rows="4" placeholder="Message" style="margin-top:8px;width:100%;"></textarea>
        <div class="input-row" style="margin-top:8px;"><input type="file" id="seal-file"><button type="button" class="btn-primary" id="btn-seal">Seal</button></div>
        <div id="seal-output" style="margin-top:10px;"></div>
      </div>
    </div>

    <div class="two-col" style="margin-top:20px;">
      <div class="panel">
        <span class="kicker-tag">OPEN</span>
        <h3 class="panel-title">Open a .ntru envelope</h3>
        <div class="input-row"><input type="file" id="open-file" accept=".ntru,.json"><button type="button" class="btn-primary" id="btn-open">Open</button></div>
        <div id="open-output" style="margin-top:10px;"></div>
      </div>

      <div class="panel">
        <span class="kicker-tag">SIGN &amp; NOTARIZE</span>
        <h3 class="panel-title">Sign a file, timestamp its hash on Solana</h3>
        <div class="input-row"><input type="file" id="sign-file"><button type="button" class="btn-sm" id="btn-sign-file">Sign (.ntrus)</button></div>
        <div class="input-row" style="margin-top:8px;"><input type="file" id="verify-sig-file" accept=".ntrus,.json"><button type="button" class="btn-sm" id="btn-verify-file">Verify file + .ntrus</button></div>
        <div class="chip-row" style="margin-top:8px;"><button type="button" class="btn-primary" id="btn-notarize">Timestamp SHA-256 on Solana mainnet</button></div>
        <p class="dim-note">Notarizing sends one Memo transaction from your wallet (network fee only, about 0.000005 SOL). NTRU indexes it; it does not write it.</p>
        <div id="sign-output" style="margin-top:10px;"></div>
      </div>
    </div>

    <div class="panel" style="margin-top:20px;">
      <div class="panel-head"><div><span class="kicker-tag">READ FROM SOLANA</span><h3 class="panel-title">NtruBook</h3></div>
        <div class="input-row" style="max-width:420px;"><input type="text" id="ntrubook-search" placeholder="Search hash, signer, tx"></div></div>
      <div class="table-wrap"><table>
        <thead><tr><th>Kind</th><th>SHA-256</th><th>Name</th><th>Signer</th><th>Slot</th><th>Tx</th></tr></thead>
        <tbody id="ntrubook-tbody"><tr><td colspan="6" class="dim-note">No records yet.</td></tr></tbody>
      </table></div>
    </div>
  </div>
</section>`;

export const AGENTS = `
<section class="section-block">
  <div class="wrap">
    <div class="section-head">
      <div class="kicker">FOR AGENTS AND TERMINALS</div>
      <h2 class="section-title">MCP server and a single-file CLI</h2>
      <p class="section-sub">Public tools need nothing. Wallet tools need an Ed25519 sign-in from the agent's Solana key. The server never generates or stores anyone's post-quantum secret keys.</p>
    </div>
    <div class="two-col">
      <div class="panel">
        <span class="kicker-tag">MCP (JSON-RPC 2.0 OVER HTTP)</span>
        <h3 class="panel-title">Endpoint</h3>
        <pre class="opened-plaintext" id="mcp-config"></pre>
        <div class="table-wrap"><table>
          <thead><tr><th>Tool</th><th>Tier</th></tr></thead>
          <tbody id="mcp-tools-tbody"></tbody>
        </table></div>
      </div>
      <div class="panel">
        <span class="kicker-tag">TRY A TOOL</span>
        <h3 class="panel-title">Console</h3>
        <select id="mcp-tool-select" style="width:100%;"></select>
        <textarea id="mcp-args-input" rows="5" style="width:100%;margin-top:8px;"></textarea>
        <button type="button" class="btn-primary" id="btn-call-mcp" style="margin-top:8px;">Call</button>
        <pre class="opened-plaintext" id="mcp-response-output" style="margin-top:10px;max-height:420px;overflow:auto;"></pre>
      </div>
    </div>
    <div class="panel" style="margin-top:20px;">
      <span class="kicker-tag">CLI · NODE 20+ · ONE FILE, NO INSTALL</span>
      <h3 class="panel-title">ntru.mjs</h3>
      <pre class="opened-plaintext" id="cli-usage"></pre>
    </div>
  </div>
</section>`;

export const SECURITY = `
<section class="section-block">
  <div class="wrap">
    <div class="section-head">
      <div class="kicker">HOW IT WORKS · WHAT IS AND IS NOT PROVEN</div>
      <h2 class="section-title">Plain answers</h2>
    </div>
    <div class="honest-grid">
      <div class="panel"><h3 class="panel-title">The scanner</h3><p class="dim-note">Reads accounts from Solana RPC at scan time. For a token mint it reads the mint and freeze authority (and Token-2022 extension authorities); for an upgradeable program it reads the upgrade authority from its ProgramData account. Each authority is checked against the Ed25519 curve: on-curve means a single key whose private key a quantum computer could derive; off-curve means a program-derived address, usually a multisig whose own signers are Ed25519 keys. If RPC fails the report says UNVERIFIED. Scores are a fixed rubric (key-controlled 85, program-controlled 50, not set 5), not a probability.</p></div>
      <div class="panel"><h3 class="panel-title">The vault</h3><p class="dim-note">Built on <a href="${VECTOR_REPO_URL}" style="text-decoration:underline;">Blueshift Vector</a> (MIT) at commit <code>${VECTOR_COMMIT.slice(0, 7)}</code>, compiled unmodified except for the program ID. Upstream has not deployed it and it has not been audited. NTRU's build is not deployed yet; it goes to <span id="sec-cluster">devnet</span> first, and to mainnet only after an outside review. The transaction digest, PDAs and instruction bytes come from Blueshift's TypeScript SDK, which NTRU's test suite checks against the program's own Rust fixture.</p></div>
      <div class="panel"><h3 class="panel-title">Your keys</h3><p class="dim-note">Generated and used in your browser or the CLI. The server only ever receives public keys and signatures. Browser storage is not a hardware wallet: export a backup, and do not keep more in the vault than you can afford to lose.</p></div>
      <div class="panel"><h3 class="panel-title">The algorithms</h3><p class="dim-note">Falcon-512 is the basis of FN-DSA (FIPS 206, still a draft). ML-DSA (FIPS 204), ML-KEM (FIPS 203) and SLH-DSA (FIPS 205) are final NIST standards. Implementations: <code>@noble/post-quantum</code> and Blueshift's Winternitz/XMSS packages, all open source.</p></div>
      <div class="panel"><h3 class="panel-title">NtruBook</h3><p class="dim-note">Records are SPL Memo transactions on Solana mainnet, signed and paid by the user's own wallet. NTRU only indexes them by transaction signature, so every row links to an explorer.</p></div>
      <div class="panel"><h3 class="panel-title">Run it yourself</h3><p class="dim-note">Every primitive runs in this tab. Benchmark them on your device:</p><button type="button" class="btn-sm" id="btn-run-benchmarks">Run benchmarks</button>
        <div class="table-wrap"><table><thead><tr><th>Scheme</th><th>Public key</th><th>Signature</th><th>Keygen</th><th>Sign</th><th>Verify</th></tr></thead><tbody id="bench-results-tbody"></tbody></table></div></div>
    </div>
  </div>
</section>`;
