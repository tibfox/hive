# Post-quantum signatures for Hive

| | |
|---|---|
| Status | Draft, with a working hived prototype |
| Target | first hardfork after HF29 (the prototype gates it on HF29 only so it can be tested today) |
| Scheme | ML-DSA-44 (FIPS 204), extensible to FN-DSA (Falcon) and SLH-DSA |
| Prototype | hived `pq-signatures` branch on top of 1.28.10 (f3969fc), fc `pq-signatures` branch; patches in `patches/` |

## 1. Summary

Hive signs every transaction with ECDSA on secp256k1 and encrypts memos with ECDH on the same curve. A large enough quantum computer breaks both with Shor's algorithm. On Hive this hits harder than on chains that hash their addresses: **every account's public keys are already published on chain**, so an attacker would not need to wait for a transaction to learn a key.

Hive also has an advantage most chains lack: **accounts are names, not keys.** Balances, posts, followers and delegations belong to the name, and the keys behind a name can be rotated with `account_update`. A migration therefore needs no new accounts and no moving of funds, only new keys.

This proposal adds post-quantum signatures in a way that changes as little as possible:

- A post-quantum key appears in authorities as a **33-byte key commitment** inside an ordinary `public_key_type`. Authorities, operations, the binary and JSON formats, and every API that lists keys keep working unchanged.
- A transaction carries post-quantum `(key commitment, signature)` pairs in a **witness extension that is excluded from the transaction id, the signing digest and the block's transaction merkle root** (Bitcoin's segwit idea, taken all the way). A separate `pq_witness_root` in the block header commits to the signatures, so **nodes can prune them from old blocks and every block still verifies against its header**.
- The 1,312-byte public key travels **once**: the first transaction a key signs registers it in chain state, later ones name it by its 33-byte commitment.
- Signature bytes count **a quarter** toward the block size limit, the transaction size limit and RC (block "weight").
- Each valid signature adds its key commitment to the set of signature keys next to the keys recovered from secp256k1 signatures. **Authority evaluation is untouched**, so multisig, hybrid (ECDSA + post-quantum) and account authorities all work as they are.
- **Every other use of keys gets the same treatment** (section 5.8): signed messages ("log in with Hive"), encrypted memos (ML-KEM-768), witness block signing, account creation and recovery. Each signature use has its own context string, so a signature made for one can never pass for another. The JavaScript library hive-js does all of it too, byte for byte compatible with hived and cli_wallet.

With all of that, **permanent chain growth stays at today's level** even if every transaction is post-quantum signed (section 6.1). The prototype implements phase 1 in hived and fc plus the vendored `mldsa-native` library, whose C code is machine-checked with CBMC. Its unit tests run on a testnet chain (section 11).

## 2. Motivation and timing

- NIST finalised ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in August 2024; FN-DSA (Falcon, FIPS 206) is in draft. NIST IR 8547 plans to deprecate quantum-vulnerable public key algorithms by 2030 and disallow them by 2035.
- Nobody knows when a cryptographically relevant quantum computer will exist. Most estimates fall in the 2030s. A Hive migration needs several years: two or three hardforks, wallet and library releases, and time for users to rotate keys. So the work has to start long before the threat is real.
- Encrypted memos are exposed to "harvest now, decrypt later": anyone can store today's memos and decrypt them once ECDH is broken. Memos already on chain cannot be protected after the fact; every year without a quantum-safe memo scheme adds more of them.
- Prior Hive work: pibara's 2020 proposals for hash-based signature libraries (see References). This proposal takes a different scheme family (lattice-based, now standardised) and goes down to consensus code.

## 3. Goals and non-goals

Goals:

1. Any account can make its authorities quantum-safe without new accounts, new names or moving funds.
2. No change for anyone who does not opt in, until a far-off sunset hardfork.
3. Byte-identical ids and digests for every transaction without post-quantum signatures; no change to how existing blocks parse.
4. Reuse Hive's authority model (weights, thresholds, account authorities) as it is.
5. Leave room for more schemes later without another format change.

Non-goals for phase 1: the secp256k1 sunset and the account recovery hardening (phases 2 and 3, section 8). Witness block signing and memo encryption, first planned for phase 2, are prototyped too (section 5.8) and could ship with phase 1.

## 4. Choice of scheme

| Scheme | Public key | Signature | Pair on chain | Verify (portable C, 1 core) | Notes |
|---|---|---|---|---|---|
| secp256k1 ECDSA (today) | 33 B | 65 B | 65 B (key is recovered) | ~50 µs (recover) | broken by Shor |
| **ML-DSA-44** (FIPS 204) | 1,312 B | 2,420 B | 3,732 B | **~68 µs measured** | final standard, integer-only, deterministic signing available |
| FN-DSA-512 / Falcon (FIPS 206 draft) | 897 B | ~666 B | ~1,563 B | ~50-100 µs | smallest; signing needs careful floating-point code; standard not final |
| SLH-DSA-128s (FIPS 205) | 32 B | 7,856 B | 7,888 B | slow, ms range | hash-only security assumptions, most conservative |

**ML-DSA-44 for phase 1** because it is a final standard, its verification is integer-only and deterministic (essential for consensus), and an implementation with machine-checked proofs exists (`mldsa-native`, PQ Code Package / Linux Foundation, Apache-2.0 OR ISC OR MIT). Benchmark: keygen 65 µs, sign 250 µs, verify 68 µs on one core of the test box with the portable C backend; x86_64/AArch64 assembly backends exist and would be faster.

The format is a `static_variant` (section 5.3), so **FN-DSA can be added as a second scheme** once FIPS 206 is final, and wallets can pick the smaller scheme. SLH-DSA is a candidate for rarely used, high-value keys (owner authority, recovery), where its size matters less than its conservative assumptions.

## 5. Specification (phase 1, as implemented in the prototype)

### 5.1 Key commitments

A post-quantum key is referenced by a 33-byte commitment stored in a normal `public_key_type`:

```
commitment = tag || SHA-256( tag || public_key )        tag = 0x10 for ML-DSA-44
```

- Compressed secp256k1 keys always start with `0x02` or `0x03`, so the tag byte can never collide with a real key. The all-zero "null key" is not a commitment either.
- The text form is the normal `STM` + base58 + RIPEMD-160 checksum, so every tool that stores or displays keys keeps working. Because of the tag byte, commitments look different from real keys even as text: `STMYx6RqjoBr5XTgTsRqWhSTgMnhefo9cKnNgrWVJ5xhhix8pwiPU` (from the tests) versus the usual `STM5`...`STM8`. Wallets recognise commitments by decoding byte 0.
- **Existing nodes already accept commitments in authorities**: `public_key_type` stores 33 bytes without checking that they are a curve point. An account can therefore register its post-quantum key *today*, with no hardfork. It stays inert until phase 1 activates, because nobody can produce a signature for it before then (tested, section 11).
- The 1,312-byte public key itself lives in a **key registry** in chain state (section 5.3), filled by the first transaction the key signs.

### 5.2 Signing payload

Signers sign exactly what they sign today:

```
sig_digest = SHA-256( chain_id || pack( transaction without its pq_signers and pq_signatures extensions ) )
```

The transaction `id` and `digest` likewise exclude the signer list and the signatures, just as today's id excludes ECDSA signatures. Key registrations (section 5.3) are ordinary signed data. Consequences:

- For every transaction without post-quantum signatures the bytes hashed are exactly today's bytes. No existing id, digest or merkle root changes.
- ECDSA and post-quantum signers sign the same digest, in any order and independently; the signer list and signatures are assembled afterwards.
- The id does not depend on signatures: no signature malleability can change an id (ML-DSA is strongly unforgeable anyway), and a signer cannot get a "new" id for the same content by signing twice.
- The block's transaction merkle root covers the signer list (permanent, like ECDSA signatures today) but not the signatures. Blocks commit to those through the `pq_witness_root` header extension (section 5.4). That is what makes them prunable.

hived computes ids and digests from the raw serialized bytes for speed. Extensions are the last field of a transaction and contain no assets, so the chain rebuilds the stripped bytes by copying everything before the extensions and re-packing only the remaining extensions. This needs neither the pack type (legacy or HF26) nor any lock, and only runs for transactions that carry post-quantum data.

### 5.3 Transaction format

`transaction::extensions` changes type from `flat_set<future_extensions>` (which only had `void_t`) to:

```cpp
struct mldsa44_signature   { fc::array<char,2420> signature; };
typedef static_variant< mldsa44_signature >  pq_signature;                             // more schemes later
struct pq_signatures_extension        { vector< pq_signature > signatures; };          // witness: prunable
struct pq_signers_extension           { vector< public_key_type > keys; };             // commitments, permanent
struct mldsa44_public_key  { fc::array<char,1312> key; };
typedef static_variant< mldsa44_public_key > pq_public_key;
struct pq_key_registration_extension  { vector< pq_public_key > keys; };              // signed, permanent
typedef static_variant< void_t, pq_signatures_extension, pq_key_registration_extension,
                        pq_signers_extension > transaction_extension;
typedef flat_set< transaction_extension >    transaction_extensions_type;
```

The i-th signature belongs to the i-th signer. And one block header extension:

```cpp
struct pq_witness_root { checksum_type merkle_root; };   // merkle root over hashes of the WHOLE transactions
```

The binary layout of every existing transaction and block is unchanged (tag 0 is still `void_t`).

**Why the signer list is permanent and separate from the signatures.** RC is consensus state (since HF29 the state stamp even hashes RC mana), so what a transaction is charged must come out the same when a node replays a block whose signatures were pruned. Each scheme has a fixed signature size, so the permanent signer list tells exactly how many signature bytes there were: weight and RC are computed from it, live and on replay alike. It also keeps "who signed" in history for good, as ECDSA signatures do today, at 33 bytes instead of 65.

Sizes for one signer:

| | Bytes | Kind |
|---|---|---|
| signer list entry (commitment) | 33 (+2 for the first) | permanent |
| ML-DSA-44 signature | 2,421 (+2 for the first) | witness, prunable, counts a quarter |
| key registration, first use of a key only | 1,315 | permanent, signed |
| ECDSA signature no longer needed (post-quantum-only authority) | -65 | |

The **key registry** (`pq_public_key_object`: commitment, 1,312-byte key, block number) is consensus state. Registrations are never pruned, so a replay from a block log without signatures rebuilds it. Registering a key that is already known is allowed and changes nothing (two first uses racing). Keys are never removed, since authorities may refer to them for years.

### 5.4 Verification rules

Transactions, after the activation hardfork:

1. Each post-quantum extension, if present, holds 1 to 16 entries (`HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION`). Signers and registrations list each key once; a signer must be a known kind of commitment.
2. Signatures need a signer list, and there must be exactly one per signer, of the signer's scheme. A signer list without signatures is a pruned transaction: structurally valid (so it replays), but its signatures cannot be checked, so it is refused wherever they are.
3. Every key a transaction registers must also be one of its signers (proof of possession; nobody fills state with keys they do not hold).
4. A signer's public key comes from the transaction's own registration, or else from the registry. An unknown key is an error ("register it by including it in the transaction").
5. Each signature must verify under FIPS 204 ML-DSA.Verify (pure mode) over `sig_digest`, with the context string `"hive-transaction-v1"`. The context binds the signature to Hive transactions, so a key used elsewhere cannot have its signatures replayed here, or the other way round.
6. Each verified signature adds the signer's commitment to the transaction's set of signature keys. A key already in the set is a duplicate signature (`tx_duplicate_sig`), as with ECDSA.
7. Authorities are evaluated exactly as today, against the combined set. Redundant post-quantum signatures follow the HF28 redundant-signature rule, like redundant ECDSA signatures.
8. Before the hardfork, any transaction carrying any post-quantum extension is rejected, whatever the node's skip flags.
9. The pending-transaction signature cap counts post-quantum signers too.
10. Signatures by keys registered in the same transaction are checked in the worker threads with the ECDSA recovery; signatures by registered keys need state and are checked on the main thread just before the authority check.

Blocks:

1. The transaction merkle root is built from transactions **without** their post-quantum signatures (signer lists included).
2. A block carrying any post-quantum signature must have a `pq_witness_root` equal to the merkle root over the hashes of its whole transactions. A block without them must not have one, except:
3. A block that has a `pq_witness_root` but no post-quantum signatures had its signatures pruned. It is accepted only when signatures are not checked anyway (replay, sync below a checkpoint, non-producing nodes that already skip signature checks of p2p blocks) and refused otherwise.
4. Every failure of rules 2 and 3 raises `block_body_mismatch_exception`, before the block enters the fork database. That is hived's existing "this copy does not match its header" error: the node blames only the peer that sent the copy and fetches the block again elsewhere, instead of remembering the block id as invalid. (The header, the id and the merkle root do not cover the signatures, so a bad copy says nothing about the block.)
5. **Weight** = serialized size - signature bytes present + signature bytes declared by the signer list / 4. `maximum_block_size` (voted by witnesses), the transaction size limit, block production, the fork-switch size check and RC history bytes use weight. A block and its pruned copy have the same weight. The raw size keeps the 2 MiB hard cap (`HIVE_MAX_BLOCK_SIZE`). Weight equals size for everything without post-quantum signers, so nothing changes for existing blocks.

RC (all from permanent data, so replays agree):

- history bytes: the transaction's weight;
- execution time: every post-quantum signer costs what an ECDSA signature costs (`verify_authority_time`; ML-DSA-44 verification is about as fast as ECDSA recovery);
- state bytes: every key registration pays for a 1,424-byte registry entry as persistent state (`pq_public_key_registration_size`).

### 5.5 Pruning

Nodes keep post-quantum signatures as long as they need them to serve peers and APIs, then drop them:

- A pruned block keeps its header, block id, transaction merkle root, signer lists and key registrations; only the `pq_signatures_extension` of each transaction goes. It replays exactly like today, because a replay does not re-check signatures of old blocks (`chain_plugin` passes `skip_transaction_signatures` on replay and below checkpoints), and it weighs and costs the same.
- **hived option `block-log-pq-signature-retention = N`** (blocks; 403,200 = 14 days; 0, the default, keeps everything). Every irreversible block goes to the block log without its post-quantum signatures, which are kept in `blockchain/pq_witnesses/` (append-only files of about 1/14 of the window each, a torn last record is cut off after a crash). Reading a block within the window (p2p sync, `block_api`, replay with validation) puts the signatures back and checks them against `pq_witness_root` before handing the block out; older blocks are served pruned. Whole files are deleted once all their blocks are older than the window.
- **Archive nodes** keep the default (0), so anyone can still check every historical signature and sync fully verified from them.
- `compress_block_log --strip-pq-signatures-below N` prunes an existing block log offline.
- HAF and hivemind do not need signatures at all and can store stripped transactions from the start.

### 5.6 Authorities: what users can do

| Goal | Authority |
|---|---|
| Quantum-safe posting key | `posting = { threshold 1, [pq_commitment: 1] }` |
| Hybrid "either key" during the transition | `{ threshold 1, [ecdsa: 1, pq_commitment: 1] }` |
| Hybrid "both keys" (safe even if ML-DSA had an unknown flaw) | `{ threshold 2, [ecdsa: 1, pq_commitment: 1] }` |
| Multisig, account authorities (`@threespeak` style delegated posting) | unchanged: account auths resolve to the other account's keys |

The "both keys" form matters for exchanges and other high-value accounts: an attacker then needs to break *both* schemes.

### 5.7 Key derivation for wallets (not consensus, but should be standard)

The prototype includes two derivations so all wallets produce the same keys:

- **From a master password**: `seed = SHA-256( "hive-pq-mldsa44-password-v1" || account || role || password )`. A quantum attacker who recovers the secp256k1 role key (`SHA-256(account || role || password)`) learns nothing about this seed. This also makes the rescue path in section 8.3 possible.
- **"Twin" of an existing private key**: `seed = SHA-256( "hive-pq-mldsa44-twin-v1" || secp256k1_secret )`. Users can upgrade without a new secret to back up. **This is only safe if the twin's commitment is registered before secp256k1 is broken**, since an attacker who recovers the secp256k1 secret can then derive the twin too. Wallets should push users to register early.

The ML-DSA private key is the 32-byte FIPS 204 seed, the same size as a secp256k1 secret, so WIF-style export, Keychain storage and QR codes keep their size.

### 5.8 The other uses of keys

A key does more than sign transactions. Each use below works with post-quantum keys in the prototype, and each keeps working with secp256k1 keys exactly as before.

| Use | secp256k1 today | Post-quantum (prototype) | Where |
|---|---|---|---|
| Transactions | ECDSA, key recovered | ML-DSA-44, context `hive-transaction-v1` (5.2 to 5.5) | consensus |
| Messages: log in with Hive, proof of ownership | ECDSA over `sha256(message)`, key recovered | `pq_message_signature`, context `hive-message-v1` | APIs, wallets |
| Encrypted memos | ECDH between the two memo keys | ML-KEM-768 to the recipient's memo key | wallets; key registry in consensus |
| Witness block signing | ECDSA `witness_signature` | `pq_block_signer` + `pq_block_signature`, context `hive-block-v1` | consensus |
| Account creation, key changes, recovery, recovery account change | ECDSA | unchanged operations, post-quantum keys in the authorities | consensus, nothing new |

**Messages.** A message signature names its signer by commitment and can carry the 1,312-byte public key: 3,768 bytes with the key, 2,455 without. With the key it verifies without a node and for a key that is not registered yet; without it the verifier looks the key up in the registry. As text it is the hex of its binary form, like a secp256k1 signature. `database_api.verify_signatures` takes post-quantum signatures in a new `pq_signatures` field next to `signatures`, so "does this signature satisfy alice's posting authority?" works for both kinds and for mixed authorities. cli_wallet has `sign_message` and `verify_message`; hive-js has `auth.signMessage` / `auth.verifyMessage`. The digest is `sha256(message)` for both kinds, as Keychain does it today.

**Encrypted memos.** A memo key can be the commitment (tag `0x20`) of an ML-KEM-768 (FIPS 203) key. Its 1,184-byte public key goes into the key registry with the transaction that makes it the memo key. That registration needs no proof of possession (a KEM key cannot sign); the registry is content-addressed, so an entry can only ever match its own commitment. A memo to such a key keeps today's text form and field layout (`#` + base58 of `from`, `to`, `nonce`, `check`, `encrypted`), so old wallets still parse it and show it unchanged. `encrypted` holds:

```
ML-KEM ciphertext (1,088 B) || sender copy (32 B) || AES-256-CBC ciphertext
shared      = SHA-512( "hive-memo-mlkem768-v1" || ss || ciphertext || from || to )
AES key, IV and check from (nonce, shared) exactly as for today's memos
sender copy = ss XOR SHA-256( "hive-memo-mlkem768-sender-v1" || sender secret || nonce || ciphertext )
```

The sender copy lets the sender read their own memo, as ECDH does today. The sender secret is the private key behind `from`, the sender's memo key of either kind. Every combination works:

| Sender's memo key | Recipient's memo key | Memo |
|---|---|---|
| secp256k1 | secp256k1 | as today |
| either | post-quantum | ML-KEM-768 to the recipient |
| post-quantum | secp256k1 | today's ECDH memo, with a secp256k1 *companion key* derived from the sender's seed |

A post-quantum memo is about 1,650 characters plus the text, so with the 2,048-character memo limit it holds **about 285 bytes of text** (open question 8). Memos stay unauthenticated encryption, as today: the signed transfer protects them, not the memo itself. Memo keys come from the master password (`SHA-256("hive-pq-mlkem768-password-v1" || account || "memo" || password)`) or as the twin of the secp256k1 memo key; FIPS 203 key generation takes `SHA-512("hive-pq-mlkem768-keygen-v1" || seed)`.

**Witness block signing.** A witness signing key can be an ML-DSA-44 commitment (`witness_update` or `witness_set_properties`; a memo key commitment is refused). Its blocks carry two header extensions:

- `pq_block_signer { key }`, 34 bytes, part of the block digest and the block id;
- `pq_block_signature { public key, signature }`, 3,735 bytes, **left out of the digest and the block id**, like the transaction signatures. `witness_signature` is all zero.

The signature carries the public key, so any node checks it in the worker threads without state, as it does for secp256k1 today. Because the signer is in the id, a copy whose signature is changed, missing or by another key is a bad copy (`block_body_mismatch_exception`: fetch it again elsewhere), never a bad block. The block keeps its id when the signature is pruned (`block-log-pq-signature-retention` and `compress_block_log` drop it together with the transaction signatures). A pruned block applies only without signature checks (replay, below a checkpoint), as in 5.5. The signature does not count toward the block weight: it is fixed overhead per block, and a block and its pruned copy must weigh the same. Cost if every witness switches: ~107 MB/day of prunable data, ~1 MB/day permanent. The witness plugin takes post-quantum keys in `private-key` (`PQMLDSA44_...`) and also signs fast-confirm transactions with them. A block is checked against the witness's key in the state before the block, so when the block carries the key change itself, the producer signs it with the old key.

**Accounts.** Creating an account with post-quantum keys only, changing keys, account recovery (`request_account_recovery`, `recover_account` signed with the old and the new owner key) and `change_recovery_account` need no new rules: post-quantum keys are ordinary members of authorities. The unit tests run that whole lifecycle with post-quantum keys only.

**Serialization.** Libraries like hive-js sign the legacy serialization (assets as `"1.000 HIVE"`), hived first tries a transaction from JSON in the HF26 serialization and, on an authority failure, again in the legacy one. A post-quantum signature that does not verify, or names an unknown key, is therefore an authority failure (`transaction_auth_exception`), just like a secp256k1 signature that recovers the wrong key. Found by the end-to-end test: a post-quantum transfer from hive-js failed until then, while votes and posts (no assets, the same bytes in both serializations) passed.

**Libraries.** hive-js (the `pq-signatures` branch of a clone) has all of the above: keys and derivations, commitments in every key field, the transaction extensions (binary and JSON), `signTransaction` with both kinds of keys, automatic key registration in `broadcast.send`, messages, memos, and the two API calls. It uses `@noble/post-quantum` (audited, MIT), bundled so it runs with hive-js's Babel 6 / webpack 1 toolchain and in Node.js 18. Its tests include known answers from hived's C libraries; the end-to-end test has cli_wallet and hive-js exchange memos and produce byte-identical message signatures.

## 6. Costs

### 6.1 Size and throughput (the real cost)

Measured mainnet load, 28 Nov to 5 Dec 2026: about 520,000 transactions per day, **17 to 18 per block on average, peaks of about 250 per block**. A sample of 1,200 recent blocks: 99.9% of transactions carry exactly one signature, votes and `custom_json` are 97% of operations, ~4,900 distinct accounts sign per hour and the top 20 sign 31% of operations (the same keys sign over and over, which is what the registry exploits). The witness-set `maximum_block_size` is **65,536 bytes**; the protocol cap `HIVE_MAX_BLOCK_SIZE` is 2 MiB. Today the chain grows by **~190 MB/day**, of which ~34 MB are ECDSA signatures.

Assuming **every** transaction is post-quantum signed by one signer:

| Design | Per tx on the wire | Permanent growth | Prunable window (14 days) | vs today, permanent |
|---|---|---|---|---|
| Today (ECDSA) | 65 B signature | ~190 MB/day | | 1x |
| ML-DSA-44, key in every tx (first prototype) | +3.67 KB | ~2.1 GB/day | | 11x |
| ML-DSA-44 + registry, no pruning | +2.39 KB | ~1.4 GB/day | | 7x |
| **ML-DSA-44 + registry + pruning (this proposal)** | **+2.39 KB** | **~175 MB/day + 1.3 KB once per key** | **~18 GB** | **≤ 1x** |
| FN-DSA-512 + registry + pruning (after FIPS 206) | +0.64 KB | ~175 MB/day | ~5 GB | ≤ 1x |
| SQIsign-class scheme (research, not standardised) | +0.12 KB | ~250 MB/day even unpruned | | 1.3x |

Permanent growth drops slightly *below* today's: a post-quantum-only transaction keeps a 35-byte signer entry instead of a 65-byte ECDSA signature. Key registrations add 1.3 KB once per key: a migration of 100,000 active keys adds ~130 MB once, and about the same to state.

Block size and RC, with weight (section 5.4):

| | Average block (17 tx) | Peak block (250 tx) |
|---|---|---|
| Today | ~6 KB | ~64 KB (at the limit) |
| ML-DSA-44 + registry, raw bytes | ~47 KB | ~660 KB |
| ML-DSA-44 + registry, **weight** | **~16 KB** | **~200 KB** |

- **Witnesses raise `maximum_block_size` about 3 to 4x** (to ~256 KiB) for peaks of fully post-quantum traffic, instead of ~15x without weight. Average blocks stay far below today's limit. Raw blocks stay far below the 2 MiB hard cap.
- **RC**: history bytes are charged on weight, so a post-quantum signed vote costs about 4x today's history RC instead of ~15x; a signer costs the same execution time as an ECDSA signature; a key registration pays persistent state RC for its registry entry (section 5.4). All of it is computed from permanent data, so replays of pruned blocks charge exactly the same.
- **Network**: every transaction still travels with its signature, ~1.3 GB/day (~15 KB/s) at full adoption. Fine for nodes, worth watching for light clients.
- Signatures are random-looking and do not compress, so block log compression does not help with them; pruning does.

### 6.2 CPU

ML-DSA-44 verification (~68 µs portable C) costs about the same as secp256k1 public key recovery. hived already verifies signatures in its worker thread pool, and the post-quantum check runs in the same place. CPU is not the bottleneck; bytes are.

## 7. Implementation status (prototype)

| Area | Status |
|---|---|
| fc: ML-DSA-44 wrapper (`fc/crypto/pq_dsa.hpp`), vendored mldsa-native v2.1.0, deterministic signing, key wiping | done |
| protocol: key commitments, signer list / signatures / registration extensions, stripped digests, verification, `sign_pq`, `register_pq_key`, key derivation | done |
| chain: raw-byte digest path, signature keys in the worker-thread cache, pending signature cap, hardfork gate | done |
| storage: `pq_witness_root` header extension, pruned-block rule, block producer | done |
| storage: key registry (`pq_public_key_object`), registry-backed verification on the main thread, undo | done |
| storage: weight for `maximum_block_size`, transaction size limit, block production, fork checks | done |
| storage: rolling window inside hived (`block-log-pq-signature-retention`), full blocks served within it | done |
| storage: `compress_block_log --strip-pq-signatures-below N` (offline pruning) | done |
| p2p: witness root failures are `block_body_mismatch_exception` (blame the copy, refetch), checked before fork_db | done |
| RC: weight as history bytes, signer verification time, persistent state for registrations; replay-consistent | done |
| APIs: `verify_authority` and `get_required_signatures` count signatures by registered keys; `database_api.find_pq_public_keys` | done |
| cli_wallet: `get_pq_private_key_from_password`, `get_pq_twin_private_key`, `import_key` of post-quantum keys, automatic signing and registration | done |
| messages: `pq_message_signature`, `database_api.verify_signatures` with `pq_signatures`, cli_wallet `sign_message` / `verify_message` | done |
| memos: fc ML-KEM-768 (vendored mlkem-native v2.1.0), memo key commitments in the registry, `crypto_memo` encrypt/decrypt, cli_wallet memo keys and memos in every combination, `find_pq_public_keys` returns public keys | done |
| witness block signing: `pq_block_signer` / `pq_block_signature`, digest and id without the signature, bad-copy rule, pruning, witness plugin and debug node keys, fast confirm | done |
| hive-js: keys, serialization, signing, registration, messages, memos, API calls | done (separate repository) |
| unit tests (`pq_signature_tests` 9, `pq_block_tests` 2, `pq_pruning_tests` 1 cases) | done, see section 11 |
| beekeeper, wax, Keychain and other wallets | todo, outside the hived repository |
| JSON schema / HAF / hivemind handling of the new extensions | todo, outside the hived repository |
| Python test-tools (testnet functional tests, cli_wallet end to end) | todo |
| FN-DSA as a second scheme | after FIPS 206 is final |

## 8. Roadmap

### 8.1 Phase 0: now, no hardfork

- Agree on the commitment format and key derivations (sections 5.1, 5.6) so wallets can start.
- Libraries (dhive, hive-tx, beem, wax) learn to recognise commitments and derive keys.
- Users and services can **already add a post-quantum commitment to their authorities** (hybrid "either key" form). It is inert until phase 1, but once phase 1 activates they are protected without acting again.

### 8.2 Phase 1: hardfork A (this prototype)

Post-quantum transaction signatures accepted. Wallets (Keychain, HiveSigner, HiveAuth, Ledger, Peak Vault) add signing. Witnesses raise `maximum_block_size` and the RC change ships.

### 8.3 Phase 2: hardfork B

- **Witness block signing** and **memos** are prototyped (section 5.8) and could move into phase 1. Witnesses should switch first, since a forged block signature attacks the whole chain.
- **Account recovery**: today a recovery proves ownership with any owner key from the last 30 days. Once secp256k1 is broken, an attacker can derive old owner keys too. Rule: if the account's current owner authority contains a post-quantum key, recovery must be signed with a post-quantum key.
- **Magi / VSC and other layer-2s** need the same work for their own keys (Magi's BLS witness signatures are also quantum-vulnerable).

### 8.4 Phase 3: hardfork C, sunset

- After a long, announced deadline, secp256k1 signatures stop satisfying any authority.
- Accounts that never migrated are frozen, not lost. **Rescue path**: an account whose keys came from a master password can prove knowledge of the password with a hash-based zero-knowledge proof (for example a STARK over `SHA-256(account || role || password)`) and set a new post-quantum authority. That proof stays secure against quantum attackers, because they recover the private key, not the password. Keys generated randomly by wallets cannot use this path; their owners must migrate before the sunset.
- Dormant high-value accounts are the hardest policy question (section 10).

## 9. Security considerations

- **Commitment collisions**: commitments use the full SHA-256 (32 bytes after the tag), so collisions cost about 2^85 even for a quantum attacker (BHT); second preimages cost about 2^128 (Grover).
- **Domain separation**: the tag is hashed into the commitment; signatures use a FIPS 204 context string; key derivations use labelled domains.
- **Deterministic signing**: wallets in exposed environments may prefer hedged (randomised) ML-DSA signing against fault attacks. Verification accepts both, so this is a wallet choice.
- **Consensus determinism**: ML-DSA verification is integer arithmetic. The vendored library's C code comes with CBMC proofs ruling out out-of-bounds memory accesses and integer overflows, and it is tested against the Wycheproof ML-DSA vectors upstream.
- **Denial of service**: verification cost is bounded by the transaction size limit and the 16-signature cap; pending transactions count post-quantum signatures against the existing cap.
- **Pre-registration (phase 0) is safe**: no one can produce a valid post-quantum signature before phase 1, and every node rejects the extension before then.
- **Supply chain**: the libraries are vendored at tagged releases (mldsa-native v2.1.0, mlkem-native v2.1.0), unmodified, each in a single compilation unit without the randomized API (no RNG dependency in consensus code).
- **Context strings**: transaction, message and block signatures use the FIPS 204 contexts `hive-transaction-v1`, `hive-message-v1` and `hive-block-v1`. A signature for one use never verifies for another, even over the same 32 bytes (tested both ways). With secp256k1 today, an ECDSA signature over `sha256(chain_id || transaction)` is a valid transaction signature whatever it was asked for, so a wallet that signs arbitrary buffers can be tricked into signing a transaction; with context strings that cannot happen.
- **Parts of a block outside its id** (transaction signatures, the producer's post-quantum signature): everything wrong with them is a bad copy, so a peer cannot get a genuine block marked invalid by tampering with them. The producer key itself is in the id.
- **Memos already on chain** cannot be protected after the fact; the earlier the memo scheme ships, the fewer memos are exposed.

## 10. Open questions

1. **Pruning window**: how many days of signatures should a full node keep (and serve) so that peers can still sync fully verified? Proposal: 14 days (403,200 blocks), matching how far behind a node can fall before it needs a snapshot or checkpoint anyway; archive nodes keep everything. Should it be on by default?
2. **Falcon now or later?** FN-DSA halves the size again but FIPS 206 is still a draft and safe signing needs constant-time floating point. Proposal: ML-DSA-44 in phase 1, FN-DSA added when final.
3. **Weight factor**: is 4 right, or should witnesses be able to vote it like `maximum_block_size`?
4. **Registration cost for small accounts**: a registry entry is 1,424 bytes of persistent state and is priced like any persistent state. In the unit tests that is ~50 billion RC per key, while a fresh account (3 HIVE creation fee) has ~5.6 billion: new users could not register their keys without a delegation. Options: keep the registry in RocksDB (like comments) and price it as disk rather than memory; price it as lasting instead of persistent state; or one subsidised registration per role, like account recovery. Needs numbers from mainnet RC pools.
5. **Dormant accounts at the sunset**: freeze forever, or allow a password-proof rescue indefinitely? What about accounts with balances but random keys?
6. **Sunset date**: tie it to NIST's 2035 "disallowed" date, or to an observed quantum milestone?
7. **Hardware wallets**: Ledger-class devices have little RAM and the ML-DSA-44 expanded secret key alone is 2.5 KB. Signing on such devices needs memory-optimised implementations and vendor work; this needs checking with Ledger app maintainers.
8. **Memo size**: a post-quantum memo holds about 285 bytes of text under the 2,048-character memo limit. Raise the limit for memos to post-quantum keys, use ML-KEM-512 (~600 bytes of text, NIST category 1), or accept it (most encrypted memos are short)?
9. **Hybrid memo encryption**: ML-KEM-768 alone, as prototyped, or combined with ECDH like TLS does (secure if either holds), at the cost of a second key in the memo key commitment?
10. **Message signing standard**: Keychain, HiveSigner and HiveAuth need to agree on the post-quantum `signBuffer` format (prototype: hex of `pq_message_signature` over `sha256(message)`).

## 11. Prototype: how to build and test

See `README.md` for the exact commands. Unit tests added in `tests/unit/tests/pq_signature_tests.cpp`:

| Test | What it proves |
|---|---|
| `mldsa44_primitives` | deterministic keys and signatures; tampered message, signature, key or context all fail; commitments are tagged, distinct and round-trip through text and JSON; derived keys are deterministic and domain separated |
| `digests_exclude_pq_signatures` | for both legacy and HF26 packing: registrations change the digest; signers and signatures change neither digest, id nor sig_digest; the merkle digest covers the signer list but not the signatures, the witness digest both; the protocol path and the chain's raw-byte path agree, also for stripping and weight; ECDSA and post-quantum keys are recovered together |
| `commitments_can_be_registered_before_the_hardfork` | phase 0 works on today's rules; post-quantum transactions are rejected before the hardfork even when an ECDSA signature would suffice; the pre-registered key signs alone after it |
| `pq_only_posting_authority` | a post-quantum-only posting authority works end to end through block production; the old ECDSA key, a foreign post-quantum key, a modified transaction, another chain id and a corrupted signature are all rejected |
| `hybrid_active_authority` | a threshold-2 ECDSA + post-quantum active authority rejects either key alone and accepts both; the transfer is applied |
| `pq_signature_limits` | duplicate signers, an empty signer list, more than 16 signers, signatures without signers, a missing signature and a pruned transaction pushed live are rejected; a redundant post-quantum signature is tolerated like a redundant ECDSA one |
| `key_registry` | unknown keys are refused; the first use stores the key, later uses are 1,315 bytes smaller; registered keys must sign; duplicate registrations are invalid, re-registering is harmless; another account can use a registered key; popping a block removes its registrations |
| `rc_and_weight_survive_pruning` | a transaction and its pruned copy have the same weight and exactly the same RC usage; registrations pay state RC, signers execution RC, signatures a quarter of their bytes |
| `api_verification_uses_the_registry` | without the registry a signature by a registered key does not count (old API behaviour), with it `verify_authority` passes and `get_required_signatures` asks for nothing more |
| `pq_block_tests/witness_root_and_weight` | produced blocks carry a correct `pq_witness_root` and weigh less than their size; a pruned copy keeps id, merkle root, registrations and weight; pruned blocks pass only without signature checks, as `block_body_mismatch_exception`; altered signatures and a missing root are caught |
| `pq_block_tests/pruned_blocks_apply_without_signature_checks` | a live node refuses a pruned block as a bad copy (`block_body_mismatch_exception`), a node without signature checks applies it and rebuilds the registry, later live signatures verify against it; a wrong witness root is refused the same way |
| `pq_key_use_tests/message_signatures` | message signatures with and without the public key, verified with and without the registry; other digest, other key, swapped key and memo-key signers fail; transaction and block signatures never pass as message signatures and back; text form round trips |
| `pq_key_use_tests/encrypted_memos` | a memo key registered by the `account_update` that sets it (no proof of possession needed); a memo key cannot be a signer; memos from a classic and from a post-quantum memo key are read by recipient and sender and by nobody else; a changed key exchange fails; old wallets get the memo back unchanged; companion-key classic memos; how much text fits |
| `pq_key_use_tests/pq_only_account_lifecycle` | an account created with post-quantum keys only (memo key registered in the same transaction) transfers, posts, changes its posting key; a thief changes the owner key; the account is recovered with the old and the new post-quantum owner keys; it changes its recovery account |
| `pq_block_tests/pq_witness_signing_key` | a witness switches to a post-quantum key and its blocks carry signer and signature, others stay secp256k1; same id, digest and weight when pruned; restored byte for byte; an altered signature or another key's signature is a bad copy, another signer another id; pushed through the normal path; `witness_set_properties` signed and registered by the signing key; back to secp256k1 |
| `database_api_tests/verify_pq_message_signatures_test` (plugin_test) | `verify_signatures` with post-quantum signatures, before and after registration, per authority level and digest, in JSON, mixed with secp256k1; `find_pq_public_keys` with public keys |
| `pq_pruning_tests/rolling_window` | a node with `block-log-pq-signature-retention = 40` serves the full, verifiable block while it is in the window, the pruned block (same id, merkle root and weight) after it, and has deleted the signature files; the registry still verifies new signatures |

Results of the last run are in `README.md`.

## References

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST, August 2024; FIPS 206 (FN-DSA) draft.
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards.
- mldsa-native, PQ Code Package: https://github.com/pq-code-package/mldsa-native (v2.1.0).
- pibara, "Some ideas for a Quantum-Resistance roadmap for HIVE": https://peakd.com/hive-161707/@pibara/some-ideas-for-a-quantum-resistance-roadmap-for-hive
- pibara, "Proposal: Design and early-development libraries for (QR) hash-based signatures": https://hive.blog/hive-161707/@pibara/proposal-design-and-early-development-libraries-for-qr-hash-based-signatures
