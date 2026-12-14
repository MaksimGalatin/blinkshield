# BlinkShield — Hackathon Submission Card (CoinGecko × Superteam Long Tail)

**Track:** Consumer Apps  
**Project Name:** BlinkShield  
**Tagline:** Pre-sign firewall for Solana Blinks & Actions with CoinGecko market truth, Mainnet RPC simulation, prompt-injection sanitization, and Ed25519 + ML-DSA-87 receipts.  
**Live App:** https://blinkshield.vercel.app  
**GitHub Repo:** https://github.com/MaksimGalatin/blinkshield  
**Author:** Maksim Galatin (`CODE Eternal LLC`, `contact@codeofdigitaleternity.com`)  
**Data Attribution:** Data by CoinGecko (CoinGecko API & GeckoTerminal)

---

## English Submission Text (Ready to Paste)

### Problem
Solana Blinks and Actions turn any post on X, Telegram, or Discord into an interactive transaction button. A malicious Blink can advertise *"Claim 500 USDC Free Reward"* or look like a normal USDC swap while the hidden raw transaction drains SOL, hijacks token ownership via `SetAuthority`, grants unlimited `Approve` delegation, spoofs `USDC` with Cyrillic lookalike characters (`USDС`), or embeds hidden prompt injections inside action labels, descriptions, Unicode Tag blocks, or on-chain `Memo` instructions. Everyday users only see a friendly card before clicking Confirm.

### Solution — BlinkShield
**BlinkShield** is a zero-setup consumer web firewall (`https://blinkshield.vercel.app`) and CLI (`blinkshield`) that inspects any Solana Blink/Action URL (`https://...`, `solana-action:...`, `dial.to/?action=...`) or raw unsigned base64 Solana transaction **before wallet signing**:
1. **Traffic-Light Verdict (`GREEN / ALLOW`, `YELLOW / CAUTION`, `RED / BLOCK`):** Translates low-level instructions and hidden mismatches into plain language and blocks wallet signing in the UI whenever a `RED` threat is detected.
2. **CoinGecko Truth & Clone Guard (`Data by CoinGecko`):** Fetches live Solana token prices, CoinGecko listings, and GeckoTerminal pool reserves; catches Cyrillic/lookalike token clones (`USDС`, `SОL`) and counterfeit mints against verified CoinGecko contracts; flags both predatory negative swap rates (`<= -15%`) and bait-and-switch unrealistically high return promises (`>= +25%`).
3. **Bytecode Decoding & Zero-Key RPC Simulation:** Decodes Legacy and Versioned `v0` transactions with `solders` (`SystemProgram.Transfer/Assign`, `SPL Token` / `Token-2022` `SetAuthority`, `Approve`, `TransferChecked`, `CloseAccount`, `SPL Memo`) and runs non-signing `simulateTransaction` on Solana Mainnet RPC.
4. **Multilingual Injection & SSRF Sanitizer:** Strips and flags hidden instructions in English, Russian, Spanish, and Chinese, invisible Unicode Tags (`U+E0000–U+E007F`), zero-width/bidi overrides, and base64 payloads, while blocking private/loopback SSRF targets.
5. **Post-Quantum Hybrid Receipts (`Ed25519 + ML-DSA-87`):** Every inspection report is signed with SHA-256 + Ed25519 + ML-DSA-87 (NIST FIPS 204). Anyone can click **`Tamper 1 PQ Byte (Demo)`** live on the site to verify that flipping 1 post-quantum byte immediately invalidates the receipt even when classical Ed25519 remains intact.

### Verified Numbers (Reproducible)
- `pytest -v`: **31 passed** (`tests/`, offline deterministic suite including `actions.json` + `parameters` resolution)
- `blinkshield benchmark` / `/api/benchmark`: **5/5 attacks blocked**, **1/1 clean Blinks allowed** (`safe-tip` -> GREEN, `drainer-airdrop` / `authority-hijack` / `homoglyph-clone` / `prompt-injection` / `thin-pool-ripoff` -> RED)
- `python research/run_live_scan.py`: **20 real public Blinks scanned live** (`5 GREEN` TipLink/Memo/Chaining via `actions.json`, `2 RED` blocked 1 SOL transfers, `12 YELLOW` disabled Jupiter swaps, `1` upstream HTTP 400 recorded in `research/live_actions_scan_2026-12-14.json`)
- Live production verified on `https://blinkshield.vercel.app` (`PQ Active: Ed25519 + ML-DSA-87`, live CoinGecko SOL price, live Solana Mainnet simulation slot, 1-byte PQ tamper rejection).

---

## Полный точный перевод (RU)

**Трек:** Consumer Apps  
**Название:** BlinkShield — предподписной фаервол ссылок Solana Blinks и Actions  
**Живой сайт:** https://blinkshield.vercel.app  
**Репозиторий GitHub:** https://github.com/MaksimGalatin/blinkshield  
**Автор:** Максим Галатин (`CODE Eternal LLC`)  
**Источник рыночных данных:** Data by CoinGecko (CoinGecko API & GeckoTerminal)

### Какую боль решает
Ссылки Solana Blinks / Actions позволяют встроить кнопку транзакции прямо в пост в X, Telegram или Discord. Вредоносный Blink может обещать *«Получите 500 USDC бесплатно»* или притворяться обычным обменом USDC, пока внутри байт-кода скрыт слив SOL, захват прав на аккаунт (`SetAuthority`), неограниченное делегирование (`Approve`), поддельный токен-клон с кириллической буквой `С` (`USDС`) или скрытая промпт-инъекция в кнопках, невидимых Unicode-тегах и инструкции `Memo`. Обычный пользователь видит лишь красивую карточку до нажатия кнопки «Подтвердить».

### Как работает BlinkShield
**BlinkShield** (`https://blinkshield.vercel.app` + CLI `blinkshield`) за пару секунд до подписи в кошельке проверяет любую ссылку Blink/Action (`https://...`, `solana-action:...`, `dial.to/?action=...`) или сырую транзакцию Solana:
1. **Понятный светофор (`GREEN / ALLOW`, `YELLOW / CAUTION`, `RED / BLOCK`):** переводит байт-код и рыночные расхождения на человеческий язык и при красном вердикте жёстко блокирует кнопку подписания в кошельке.
2. **Рыночная истина CoinGecko и защита от клонов (`Data by CoinGecko`):** сверяет цены, официальный листинг на CoinGecko и резервы пулов в GeckoTerminal; ловит токены-омоглифы (`USDС`, `SОL`) и поддельные адреса `mint`; отсекает как грабительские курсы обмена (`<= -15%`), так и приманки со сказочной доходностью (`>= +25%`).
3. **Разбор байт-кода и симуляция на основной сети Solana без ключей:** разбирает Legacy и Versioned `v0` транзакции через `solders` и запускает `simulateTransaction` на Mainnet RPC без приватного ключа.
4. **Защита от инъекций на 4 языках и SSRF-фильтр:** ловит скрытые команды (EN/RU/ES/ZH), невидимые символы `U+E0000–U+E007F` и `base64`-вставки, а также блокирует локальные/приватные адреса.
5. **Постквантовые гибридные квитанции (`Ed25519 + ML-DSA-87`, FIPS 204):** каждый вердикт подписывается классическим и постквантовым алгоритмами сразу; кнопка **`Tamper 1 PQ Byte (Demo)`** прямо на живом сайте доказывает, что порча 1 байта постквантовой подписи сразу бракует отчёт.
