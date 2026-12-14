# BlinkShield — 3-Minute Demo Script (No Face, Screen Recording)

**Target length:** ~2 minutes 30 seconds  
**Track:** Consumer Apps — CoinGecko × Superteam *Long Tail* Hackathon

1. **0:00 – 0:25 · The Problem (15s–25s)**
   - Show the live **BlinkShield** inspector homepage.
   - Explain: anyone can publish a Solana Blink saying *"Claim 500 USDC Free Reward"* while the underlying transaction steals `1.5 SOL`, hijacks `SetAuthority`, spoofs `USDC` with Cyrillic `USDС`, or plants hidden Unicode Tag prompt injections.
   - Highlight the **`PQ Active: Ed25519 + ML-DSA-87 (FIPS 204)`** badge and **`Data by CoinGecko`** attribution.

2. **0:25 – 1:05 · Catching a Bait-and-Switch Drainer Live (40s)**
   - Click **`Fake 500 USDC Airdrop Drainer [BLOCK]`**.
   - Show the instant **`RED — BLOCK`** verdict (`Risk Score: 85/100`) and disabled **`Signing Blocked (RED)`** wallet gate.
   - Point out the `CoinGecko` live SOL price conversion (`1.5 SOL` outflow in USD), decoded `SystemProgram.Transfer` bytecode, and Solana Mainnet RPC `simulateTransaction` slot.

3. **1:05 – 1:45 · Catching Homoglyphs & Prompt Injections (40s)**
   - Click **`USDС Homoglyph Clone [BLOCK]`** -> point out CoinGecko's verified `USDC` mint vs Cyrillic `USDС` (`\u0421`) counterfeit mint alert.
   - Click **`Hidden Unicode Tag + Prompt Injection [BLOCK]`** -> point out detected invisible `U+E0000` tag characters, sanitized preview `[removed: instruction-like text]`, and `SPL Token Approve` delegate risk.

4. **1:45 – 2:15 · Allowing Safe Blinks + Post-Quantum Tamper Proof (30s)**
   - Click **`Safe Tip 0.05 SOL [ALLOW]`** -> **`GREEN — ALLOW`** (`Risk Score: 0/100`), wallet gate unlocked.
   - Click **`Verify Hybrid Receipt`** -> `VALID: sha256_ok=true, ed25519_ok=true, pq_ok=true`.
   - Click **`Tamper 1 PQ Byte (Demo)`** -> proves classical `Ed25519` still passes (`ed25519_ok=true`), while `ML-DSA-87` detects the 1-byte tamper and **rejects the receipt (`valid=false`)**.

5. **2:15 – 2:45 · Real External Blinks & Benchmark Closing (30s)**
   - Click **`Live External: TipLink Donate [ALLOW]`** (`https://tiplink.io/blinks/donate?...`): BlinkShield resolves `tiplink.io/actions.json`, decodes the `0.01 SOL` tip, checks CoinGecko, and allows signing (`GREEN`).
   - Click **`Live External: 1 SOL Transfer [BLOCK]`** (`https://solana-actions.vercel.app/transfer-sol`): BlinkShield detects `1.0000 SOL` unexplained outflow with no asset return and blocks it live (`RED`).
   - Click **`Run Adversarial Benchmark`** (`5/5` attacks blocked, `1/1` clean allowed) or show `pytest -v` (`31 passed`).
   - Show GitHub repo `github.com/MaksimGalatin/blinkshield` and CoinGecko attribution.
