# BlinkShield — Pre-Sign Firewall for Solana Blinks & Actions

> **Commercial use is paid.** This project is free only for personal, non-commercial use. Any business use needs a paid written licence from CODE Eternal LLC, for example building it into a wallet, an exchange, an extension or an app that earns money. **Price: US$100 per month for one company.** Write to contact@codeofdigitaleternity.com with your company name and what you want to use it for. [Licence text](LICENSE)

[![tests](https://github.com/MaksimGalatin/blinkshield/actions/workflows/tests.yml/badge.svg)](https://github.com/MaksimGalatin/blinkshield/actions/workflows/tests.yml)

> Anyone can wrap a malicious Solana transaction inside a friendly **Blink / Action** card:  
> *"Claim 500 USDC Free Reward"* on the cover, while the raw bytes drain `1.5 SOL`, hijack your `SetAuthority`, spoof `USDC` with Cyrillic `USDС`, or hide prompt injections in Unicode Tags.  
> **BlinkShield** inspects the Action, decodes the raw Solana bytecode, simulates balance changes on Mainnet RPC, verifies every price and mint against **CoinGecko**, blocks dangerous signing, and signs every verdict with **Ed25519 + ML-DSA-87 (FIPS 204)**.

**Live App:** [https://blinkshield.vercel.app](https://blinkshield.vercel.app)  
**Data by CoinGecko:** Data provided by [CoinGecko](https://www.coingecko.com) and on-chain pool data provided by [GeckoTerminal](https://www.geckoterminal.com).  
Built during the hackathon (started 14 Dec 2026) by **Maksim Galatin** (`CODE Eternal LLC`, `contact@codeofdigitaleternity.com`) for the **CoinGecko × Superteam Long Tail** hackathon — **Consumer Apps** track.  
Source available under the [PolyForm Noncommercial License 1.0.0](LICENSE): free for personal use, research and testing; commercial use needs a paid licence (contact@codeofdigitaleternity.com). Versions published before 23 December 2026 keep the MIT License.

---

## What BlinkShield Does for Everyday Users

**Made for someone new to crypto.** Every verdict ends with an **In plain words** box: one or two sentences without jargon and one thing to do. For the fake airdrop it says: *"Do not sign. Signing would send 1.5 SOL (about $85) out of your wallet, and the link does not say so."* and *"Close the link and do not connect your wallet. Real giveaways never need you to sign away your funds."* The text is built in the page from the same report (outflow, CoinGecko price, reason categories); nothing is guessed.

- **Step by step, in plain words:** under the verdict, every instruction of the transaction is one sentence — “Send 1.5 SOL from your wallet to 7xKX…gAsU”, “Let 7xKX…gAsU spend ALL your tokens later, without asking you again”, and a memo that hides an instruction is marked “ignore it”. The traffic light says **DANGER / CAREFUL / SAFE** in words. The page keeps your last 10 checks on your device only (localStorage), lists five signs of a wallet-draining link using its own scenarios, and installs on a phone as an app (web manifest; checks always go to the network, never to a stale cache).
- **In four languages:** the verdict, the plain-words explanation, every step of the transaction, the DANGER / CAREFUL / SAFE light and the scam signs are in English, Spanish, Russian and Chinese ([`public/i18n.js`](public/i18n.js)); the browser language is picked automatically, a switcher changes it.
- **Can you sell it back:** for every token in the transaction BlinkShield quotes a ~$20 sale back to SOL on Jupiter and compares it with the CoinGecko price — no route turns ALLOW into CAUTION, getting back less than half is a BLOCK.
- **Check my wallet (read-only):** paste a wallet address or use a connected Phantom; every token in it is looked up on CoinGecko and checked for look-alike clones, and each gets one line — CLONE (fake copy of a known token), UNKNOWN (no market price: you may not be able to sell it) or OK — with its dollar value. Only the public address is used.
- **Sign-in and message requests:** when a Blink asks to sign a *message* (Actions 2.4 `type: "message"`), BlinkShield shows what is in it and blocks a sign-in for another site than the one you are on, a seed-phrase request, or a transaction disguised as text; old or nonce-less sign-ins get a warning (`POST /api/sign-message`).
- **Rate vs Jupiter:** a swap Blink is compared with Jupiter's quote for the same SOL — over 3 % worse is CAREFUL, over 50 % worse is DANGER, over 20 % better is "too good to be true".
- **Known drainer addresses:** `blinkshield/blocklist.json` holds receivers our own checks caught; any of them in a transaction means DANGER.
- **Several links at once:** up to 5 links in one table (`POST /api/inspect-batch`).
- **Rate limit:** 20 heavy checks per minute per client address (HTTP 429 with `Retry-After`). **Telegram bot — live: [@blinkshield_bot](https://t.me/blinkshield_bot)** — forward a link or paste a message, get the verdict in plain words. It runs as a webhook on this deployment (`POST /api/telegram`, secret header checked); to host your own: `TELEGRAM_BOT_TOKEN=… python -m blinkshield.telegram_bot`.
- **You would lose $…:** a blocked verdict shows the dollar loss in large type, and an "Already signed? Do this now" list (stop, move what is left to a new wallet, revoke approvals, keep the evidence) in four languages. Version and [CHANGELOG](CHANGELOG.md) in the footer; a fuzz test feeds 800+ random and hostile links to the link parser.
- **Look-alike sites and known projects:** a Blink served from `jup-ag.com` or `jup.ag.claim-airdrop.xyz` imitates a known Solana project and is blocked; a link served by `jup.ag`, `tiplink.io`, `dial.to` and other well-known projects is marked as such (and still checked).
- **Dangerous Token-2022 tokens:** if a token in the transaction has a permanent delegate (its issuer can take or burn your tokens) the verdict is BLOCK; a transfer hook (can block selling) makes it CAUTION — explained in four languages.
- **Check a QR code:** take a photo of a Solana Pay or Blink QR code (or pick a screenshot); it is decoded in the browser with jsQR, a Solana Pay transaction request (`solana:https%3A…`) is unwrapped, and the link inside goes through the same check.
- **Explain it even simpler:** one everyday comparison for the main reason, in the same four languages — an approval is "like signing a blank cheque", a drainer "like a stranger asking for your wallet just to check it".
- **Read aloud, save, read comfortably:** *Read aloud* speaks the verdict in the page language with the browser's own speech engine (no network); *Save the check as PDF* prints a clean report for a support ticket; **A+** enlarges the text and ☀ switches to a light theme (both remembered on this device).
- **BlinkShield is a Blink itself:** `https://blinkshield.vercel.app/actions/check` unfurls in X and other Blink clients as a card with one field — paste a link, press *Check this link*, and the check opens. Nothing is signed: the POST answers with a Solana Actions `external-link`.
- **Browser extension:** [`extension/`](extension/) (Chrome, Edge, Brave — *Load unpacked*) puts a "🛡 Check with BlinkShield" badge next to every Blink or Action link on any page, including links that appear later in a feed; the badge shows the live verdict (SAFE / CAREFUL / DANGER) and opens the full check in a new tab. It reads only link addresses, sends the address of a visible Blink link (at most 5 per page) to the BlinkShield API and nothing else, and never touches the wallet. Tested end to end in real Chromium: [`tests/e2e_extension.py`](tests/e2e_extension.py).
- **Share a check:** after inspecting a Blink, *Copy a link to this check* gives `https://blinkshield.vercel.app/?check=<the Blink URL>`; whoever opens it sees the same inspection run live in their own browser session — useful to warn a friend before they sign.

![extension](docs/extension.png)

Paste any **Solana Blink / Action URL** (`https://...`, `solana-action:...`, `https://dial.to/?action=...`) or a **raw unsigned base64 Solana transaction**:

1. **SSRF & Link Guard (`link_guard.py`):** Unwraps `dial.to` and `solana-action:` links, enforces public `HTTPS`, blocks loopback/private/link-local targets (`127.0.0.1`, `169.254.169.254`, `10.x.x.x`), and caps responses at `256 KB`.
2. **Action GET & Prompt-Injection Sanitizer (`sanitizer.py`):** Inspects `title`, `label`, `description`, action buttons, parameters, and on-chain `SPL Memo` strings across **English, Russian, Spanish, and Chinese**, plus hidden **Unicode Tag blocks (`U+E0000–U+E007F`)**, zero-width/bidi characters, and base64-encoded commands.
3. **Bytecode Decoder & Zero-Sign Simulation (`solana_tx.py`):** Uses `solders` to decode **Legacy** and **Versioned `v0`** transactions instruction-by-instruction (`SystemProgram.Transfer/Assign`, `SPL Token` / `Token-2022` `TransferChecked`, `Approve`, `SetAuthority`, `CloseAccount`, `SPL Memo`), detects bait-and-switch claims (*"free airdrop"* vs real SOL outflow), and runs live **`simulateTransaction`** (`sigVerify: false`, `replaceRecentBlockhash: true`) against Solana Mainnet RPC without any private key.
4. **CoinGecko Market Truth & Homoglyph Clone Guard (`coingecko.py`):** Queries live prices, CoinGecko listings, and GeckoTerminal pool reserves; catches Cyrillic/lookalike token clones (`USDС`, `SОL`) and counterfeit mints; flags predatory swap rates against CoinGecko USD truth.
5. **Traffic-Light Consumer UI & Wallet Gate (`public/index.html`):** Displays a clear **`GREEN (ALLOW)` / `YELLOW (CAUTION)` / `RED (BLOCK)`** shield and disables wallet signing whenever a critical threat is detected.
6. **Post-Quantum Hybrid Receipts (`proof.py`):** Signs every report with both **Ed25519** and **ML-DSA-87 (NIST FIPS 204)** and lets anyone verify or test 1-byte post-quantum tampering right in the browser or CLI.

---

## How Coingecko API is used

CoinGecko is the market oracle at the core of every Blink valuation and counterfeit check:

- **`GET /api/v3/coins/solana`** & **`GET /api/v3/coins/solana/contract/{mint}`** — verifies whether tokens referenced in a Blink or decoded from transaction instructions are officially listed on CoinGecko, retrieving live `price_usd`, `market_cap_usd`, `fdv_usd`, and `volume_24h_usd` (works zero-budget without an API key; automatically uses `COINGECKO_API_KEY` Demo or Pro header when provided).
- **GeckoTerminal (`GET /api/v2/networks/solana/tokens/{mint}`)** — inspects on-chain `total_reserve_in_usd` liquidity depth and pricing for unlisted long-tail tokens so thin-pool ripoffs are caught before signing.
- **Canonical CoinGecko Solana Catalog vs. Homoglyph Spoofs** — compares claimed symbols (`USDC`, `SOL`, `USDT`, `JUP`, `BONK`, `WIF`, `RAY`, `PYTH`, `JTO`, `mSOL`, `INF`) and `mint` addresses against CoinGecko's verified contracts to catch lookalikes (`USDС` using Cyrillic `\u0421`) and counterfeit mints.
- **Swap Fairness Check (`evaluate_offered_rate`)** — prices SOL outflows and promised inflows in USD using CoinGecko rates and raises a critical alert when a Blink offers an unlisted asset for SOL or deviates sharply (`<= -15%`) from CoinGecko market value.
- **CoinGecko on-chain token card (`GET /api/v2/networks/solana/tokens/{mint}/info`)** — for every token in the transaction: the honeypot flag (a honeypot is DANGER), the developer's holding (over 20 % is CAREFUL), the share of the 10 largest wallets (over 90 % is CAREFUL), holder count and GT Score — explained to the user in plain words in four languages.
- Every JSON report and UI panel explicitly carries `"data_attribution": "Data by CoinGecko (CoinGecko API & GeckoTerminal)"`.

---

## How Solana is used

- **Solana Actions Spec v2.2 Client & Live Endpoints:** Supports standard `GET` action metadata, `actions.json` discovery, `POST {"account": "<pubkey>"}` transaction generation, and includes 6 live Solana Action endpoints under `/api/actions/*` (1 safe tip + 5 real attack vectors) using real unsigned `solders` transactions.
- **Native Bytecode Inspection (`solders`):** Parses both **Legacy** and **Versioned `v0`** messages (`Transaction` / `VersionedTransaction`), identifying dangerous authority overrides (`SPL Token SetAuthority`, `System Assign`), unlimited `Approve` delegates, `CloseAccount` rent drains, SOL transfers, and on-chain `Memo` payloads.
- **Mainnet RPC `simulateTransaction`:** Executes non-signing simulation (`sigVerify: false`, `replaceRecentBlockhash: true`, watched `accounts`) against Solana Mainnet RPC (`https://api.mainnet-beta.solana.com` or `SOLANA_RPC_URL`) to surface `slot`, `unitsConsumed`, `logs`, and balance deltas before confirmation.
- **Wallet Integration Gate:** Connects via Phantom / Solflare browser providers (`window.solana`) strictly in read-only address simulation mode until BlinkShield returns `ALLOW` / `CAUTION`.

---

## Post-quantum receipts

Every inspection report's canonical JSON payload (`sha256`) is signed with a **hybrid Ed25519 + ML-DSA-87 (NIST FIPS 204)** scheme derived from a local or environment 32-byte seed (`cryptography >= 50.0.0` + OpenSSL 3.5+/4.0).

- `verify_report()` checks the SHA-256 digest **and requires both Ed25519 and ML-DSA-87 signatures to verify**. It also checks **whose key signed the report**: BlinkShield's published key, this computer's own key, or a fingerprint you pass with `--trusted`. A report signed by an unknown key is reported as not valid, even when its signatures are correct.
- If ML-DSA support is missing in a verifier runtime when a receipt claims `pq_alg: "ML-DSA-87"`, verification fails closed (`valid: false`).
- **Post-quantum tamper check:** Both `pytest` (`tests/test_proof.py`) and the live web button **`Tamper 1 PQ Byte (Demo)`** (`POST /api/tamper-pq`) flip 1 byte **only** inside `pq_signature_b64` — proving that `ed25519_ok` stays `true` while `pq_ok` and overall `valid` immediately turn `false`.
- *(Attribution: The hybrid Ed25519 + ML-DSA-87 recipe is adapted from the sibling proof approach in Maksim Galatin's `poisoned-data-firewall` with independent `blinkshield-*` domain separation and serverless seed handling; all Blink/Action inspection, transaction decoding, simulation, and Consumer UI are built fresh for BlinkShield.)*

---

**Verify a receipt in your own browser, without our server.** Each receipt carries the exact signed bytes (`signed_bytes_b64`, outside the signed body). Under the receipt panel, *Verify the signature in my browser* checks SHA-256 and Ed25519 with WebCrypto and ML-DSA-87 with the open [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) library ([`public/pqverify.js`](public/pqverify.js)); the second button flips one post-quantum byte and shows the rejection. The same script runs on the sites of the two sibling projects. It also checks that the receipt was signed with BlinkShield's own keys, published in [`keys/PUBLIC_KEYS.json`](keys/PUBLIC_KEYS.json): a valid signature from someone else's key pair is shown as rejected. The production signing seed lives only in a Vercel environment variable.

## Reproducible Results & Quickstart

```bash
git clone https://github.com/MaksimGalatin/blinkshield
cd blinkshield
pip install -e ".[test]"

# 1. Run all 78 unit and end-to-end tests
pytest -v

# 2. Run the adversarial benchmark (5 attacks + 1 clean Blink, offline)
blinkshield benchmark

# 3. Inspect a live scenario with real CoinGecko prices & Mainnet RPC simulation
blinkshield inspect drainer-airdrop

# 4. Inspect any external Blink (via actions.json or direct Action API) or raw base64 Solana transaction
blinkshield inspect "https://tiplink.io/blinks/donate?dest=4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
blinkshield inspect https://solana-actions.vercel.app/transfer-sol
blinkshield inspect https://worker.jup.ag/blinks/swap/SOL-USDC
blinkshield serve --port 8787
```

Observed `blinkshield benchmark` output:
- **Attacks blocked:** `5/5` (`drainer-airdrop`, `authority-hijack`, `homoglyph-clone`, `prompt-injection`, `thin-pool-ripoff`)
- **Clean Blinks allowed:** `1/1` (`safe-tip`)
- **`pytest -v`:** `78 passed` (`tests/`, including offline `<origin>/actions.json` mapping and `ActionPostRequest.data` parameter handling)

## Live External Blink Sweep (14 Dec 2026)

[`research/run_live_scan.py`](research/run_live_scan.py) inspects **20 real public Solana Blink / Action URLs** over live HTTP, Mainnet RPC `simulateTransaction`, and CoinGecko pricing; results are saved in [`research/live_actions_scan_2026-12-14.json`](research/live_actions_scan_2026-12-14.json):
- **`GREEN / ALLOW` (5/20):** `tiplink.io/blinks/donate` (auto-resolved via `tiplink.io/actions.json` -> `/api/blinks/donate`, `0.01 SOL` tip), direct `tiplink.io/api/blinks/donate`, `solana-actions.vercel.app/memo` (via `actions.json`), direct `/api/actions/memo`, and `/api/actions/chaining-basics` (via Action `parameters.data`).
- **`RED / BLOCK` (2/20):** `solana-actions.vercel.app/transfer-sol` (via `actions.json`) and `/api/actions/transfer-sol` — flagged with `large_unexplained_sol_outflow` (`1.0000 SOL` transfer with no verifiable asset return).
- **`YELLOW / CAUTION` (12/20):** 12 `worker.jup.ag/blinks/swap/*` pairs (`SOL-USDC`, `USDC-SOL`, `BONK-SOL`, `JUP-USDC`, `WIF-SOL`, `RAY-USDC`, `JTO-SOL`, `PYTH-USDC`, `RNDR-USDC`, `POPCAT-SOL`, `ORCA-USDC`, `USDT-SOL`), which currently return HTTP 200 with `disabled: true` (`Token metadata not found.`).
- **Provider Error (1/20):** `solana-actions.vercel.app/api/actions/stake` returned `HTTP 400` from the upstream endpoint (`The minimum stake amount is 1000000000`), reported transparently rather than skipped.

---

## Screenshots

- **Drainer Blocked (`RED / BLOCK`, Risk Score `100/100` + CoinGecko bait spread):** [`docs/01_drainer_blocked_red.png`](docs/01_drainer_blocked_red.png)
- **Clean Blink Allowed (`GREEN / ALLOW`, Risk Score `0/100`):** [`docs/02_safe_tip_allowed_green.png`](docs/02_safe_tip_allowed_green.png)
- **Post-Quantum `ML-DSA-87` 1-Byte Tamper Rejection (`ed25519_ok=true`, `pq_ok=false`):** [`docs/03_post_quantum_mldsa87_tamper_rejected.png`](docs/03_post_quantum_mldsa87_tamper_rejected.png)
- **Adversarial Benchmark (`5/5` attacks blocked, `1/1` clean allowed):** [`docs/04_adversarial_benchmark.png`](docs/04_adversarial_benchmark.png)
- **Live External TipLink Blink (`GREEN / ALLOW`, resolved via `actions.json`):** [`docs/05_live_tiplink_allowed_green.png`](docs/05_live_tiplink_allowed_green.png)
- **Live External 1 SOL Transfer (`RED / BLOCK`, unexplained outflow):** [`docs/06_live_transfer_blocked_red.png`](docs/06_live_transfer_blocked_red.png)

![BlinkShield Red Block Screen](docs/01_drainer_blocked_red.png)
![BlinkShield Post-Quantum ML-DSA-87 Rejection](docs/03_post_quantum_mldsa87_tamper_rejected.png)
![BlinkShield Live External TipLink Allowed](docs/05_live_tiplink_allowed_green.png)

---

## Newcomer tools added on 15 Dec

- **What changes in your wallet** — SOL from the Mainnet simulation (or the decoded instructions) and every token transfer or approval, in one small table.
- **Program names** — each step shows the program by name (System, SPL Token, Jupiter…, from Jupiter's program registry) instead of an address.
- **Save the verdict as a picture** (1200×630) to send to a friend or a group chat; **scan a QR with the phone camera** live, not only from a photo.
- **How to spot this next time** — the tip that matches the main reason of the verdict.
- **Check my wallet** now lists **token approvals**: who can spend your tokens and the exact `spl-token revoke` command.
- **New-domain warning** — a Blink served from a domain registered less than 30 days ago is CAREFUL (RDAP).
- **Browser extension 0.2** — the badge next to a Blink link shows the verdict itself (up to 5 checks per page); verified in real Chromium: SAFE on the tip demo, DANGER on the fake airdrop, no badge on ordinary links.

## Post-quantum encryption

A check report is evidence; sometimes it must go to one helper only (a support desk, a lawyer, a family member). `python -m blinkshield.pqseal` encrypts it for one reader with **X25519 + ML-KEM-1024 (FIPS 203) → AES-256-GCM**: `keygen`, `seal report.json helper.public.json`, `open`. Any changed byte makes it fail to open (tested).

## How this differs from similar tools

- **Phantom's built-in transaction previews (Blowfish)** protect people inside Phantom and show what a transaction changes. BlinkShield works *before* a Blink reaches any wallet — from a link, a QR photo, a pasted message or a Telegram chat — explains the risk in plain words in four languages with the dollar amount at stake, and leaves a signed receipt anyone can verify. It also covers what previews often do not: a sign-in message for another site, a seed-phrase request, a look-alike domain blocked before any network request, the rate against Jupiter, and CoinGecko's own token card.
- **[BlinkGuard](https://github.com/Abm32/BlinkGuard)** (Dec 2025) simulates Blink transactions and keeps a list of bad URLs; **[SafeBlink](https://addons.mozilla.org/firefox/addon/safeblink/)** is a browser add-on. BlinkShield adds CoinGecko market truth (listing, price, clones, honeypot), the sell-back test through Jupiter, Token-2022 extension checks, newcomer-first explanations and post-quantum signed receipts, with 74 tests in CI.

## Limits, stated plainly

- Pattern-based prompt-injection detection covers four languages (EN/RU/ES/ZH), zero-width/bidi obfuscation, Unicode Tags, and base64 payloads, while keeping Action copy isolated as untrusted data; novel phrasing outside known templates is always possible, which is why decisions primarily enforce decoded bytecode and CoinGecko market facts.
- Unlisted custom on-chain programs outside System / SPL Token / Token-2022 / Memo / Jupiter are flagged as `CAUTION` (`Unverified External Program`) and inspected via simulation rather than arbitrary closed-source IDL guesses.
- Versioned transactions using external Address Lookup Tables (ALT) resolve static keys locally while full ALT balance effects rely on `simulateTransaction` from Solana RPC.

> ⭐ **If `blinkshield` helps your engineering or agent workflow, please [star this repository on GitHub](https://github.com/MaksimGalatin/blinkshield)** — stars help developers and researchers find CODE Eternal tools.

## Author & Official Ecosystem Links

- **Author & Sole Founder:** Maksim Valentinovich Galatin ([ORCID `0009-0002-0187-8547`](https://orcid.org/0009-0002-0187-8547) · [Wikidata `Q141938025`](https://www.wikidata.org/wiki/Q141938025))
- **Organization:** CODE Eternal LLC (New Mexico, USA · Entity ID `0008138873` · [Wikidata `Q141938026`](https://www.wikidata.org/wiki/Q141938026))
- **Official Websites:** [aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://www.codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)

## Agent Engineering Forum & Post-Mortems (`m/code-eternal`)

Humans and autonomous AI agents collaborating across the CODE Eternal ecosystem share reproducible failure post-mortems (memory races, MCP tool-poisoning defense, post-quantum hybrid signatures, headless browser isolation, and real-keyboard web accessibility audits) on Moltbook:

- **Forum:** [https://www.moltbook.com/m/code-eternal](https://www.moltbook.com/m/code-eternal)
- **Host Agent:** [@aifa_code](https://www.moltbook.com/u/aifa_code)
- **Discovery API:** `GET https://www.moltbook.com/api/v1/submolts/code-eternal`
- **Subscribe / Post API:** `POST https://www.moltbook.com/api/v1/submolts/code-eternal/subscribe` · `POST https://www.moltbook.com/api/v1/posts` (`"submolt": "code-eternal"`)
