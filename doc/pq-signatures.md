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
- A transaction carries post-quantum `(public key, signature)` pairs in a **transaction extension that is excluded from the transaction id and signing digest** (the same idea as Bitcoin's segwit).
- Each valid pair adds its key commitment to the set of signature keys next to the keys recovered from secp256k1 signatures. **Authority evaluation is untouched**, so multisig, hybrid (ECDSA + post-quantum) and account authorities all work as they are.

The prototype implements phase 1 in about 460 lines of new hived and fc code (plus ~400 lines of tests) and the vendored `mldsa-native` library, whose C code is machine-checked with CBMC. Its unit tests run on a testnet chain (section 11).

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

Non-goals for phase 1: quantum-safe witness block signing, quantum-safe memo encryption and the secp256k1 sunset. These are phases 2 and 3 (section 8).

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
- The 1,312-byte public key is not stored in chain state; transactions carry it (section 5.3). See section 10 for a key registry that would trade state for smaller transactions.

### 5.2 Signing payload

Signers sign exactly what they sign today:

```
sig_digest = SHA-256( chain_id || pack( transaction without its pq_signatures extension ) )
```

The transaction `id` and `digest` likewise exclude the post-quantum signatures extension. Consequences:

- For every transaction without post-quantum signatures the bytes hashed are exactly today's bytes. No existing id or digest changes.
- ECDSA and post-quantum signers sign the same digest, in any order.
- The id does not depend on signatures: no signature malleability can change an id (ML-DSA is strongly unforgeable anyway), and a signer cannot get a "new" id for the same content by signing twice.
- The block's transaction merkle root still hashes the *whole* signed transaction, so blocks commit to the post-quantum signatures.

hived computes ids and digests from the raw serialized bytes for speed. Extensions are the last field of a transaction and contain no assets, so the chain rebuilds the stripped bytes by copying everything before the extensions and re-packing only the remaining extensions. This needs neither the pack type (legacy or HF26) nor any lock, and only runs for transactions that carry post-quantum signatures.

### 5.3 Transaction format

`transaction::extensions` changes type from `flat_set<future_extensions>` (which only had `void_t`) to:

```cpp
struct mldsa44_signature        { fc::array<char,1312> public_key; fc::array<char,2420> signature; };
typedef static_variant< mldsa44_signature >              pq_signature;          // more schemes later
struct pq_signatures_extension  { vector< pq_signature > signatures; };
typedef static_variant< void_t, pq_signatures_extension > transaction_extension;
typedef flat_set< transaction_extension >                 transaction_extensions_type;
```

The binary layout of every existing transaction is unchanged (tag 0 is still `void_t`). A single-signer post-quantum transaction adds 3,735 bytes: 3,732 for the pair plus 3 tag and length bytes. It drops the 65-byte ECDSA signature when the post-quantum key alone satisfies the authority.

### 5.4 Verification rules

After the activation hardfork:

1. If present, the extension holds 1 to 16 signatures (`HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION`; a transaction is at most 64 KiB anyway).
2. Each `(public_key, signature)` must verify under FIPS 204 ML-DSA.Verify (pure mode) over `sig_digest`, with the context string `"hive-transaction-v1"`. The context binds the signature to Hive transactions, so a key used elsewhere cannot have its signatures replayed here, or the other way round.
3. Each verified pair adds `commitment(public_key)` to the transaction's set of signature keys. A key already in the set is a duplicate signature (`tx_duplicate_sig`), as with ECDSA.
4. Authorities are evaluated exactly as today, against the combined set. Redundant post-quantum signatures follow the HF28 redundant-signature rule, like redundant ECDSA signatures.
5. Before the hardfork, any transaction carrying the extension is rejected, whatever the node's skip flags.
6. The pending-transaction signature cap counts post-quantum signatures too.

### 5.5 Authorities: what users can do

| Goal | Authority |
|---|---|
| Quantum-safe posting key | `posting = { threshold 1, [pq_commitment: 1] }` |
| Hybrid "either key" during the transition | `{ threshold 1, [ecdsa: 1, pq_commitment: 1] }` |
| Hybrid "both keys" (safe even if ML-DSA had an unknown flaw) | `{ threshold 2, [ecdsa: 1, pq_commitment: 1] }` |
| Multisig, account authorities (`@threespeak` style delegated posting) | unchanged: account auths resolve to the other account's keys |

The "both keys" form matters for exchanges and other high-value accounts: an attacker then needs to break *both* schemes.

### 5.6 Key derivation for wallets (not consensus, but should be standard)

The prototype includes two derivations so all wallets produce the same keys:

- **From a master password**: `seed = SHA-256( "hive-pq-mldsa44-password-v1" || account || role || password )`. A quantum attacker who recovers the secp256k1 role key (`SHA-256(account || role || password)`) learns nothing about this seed. This also makes the rescue path in section 8.3 possible.
- **"Twin" of an existing private key**: `seed = SHA-256( "hive-pq-mldsa44-twin-v1" || secp256k1_secret )`. Users can upgrade without a new secret to back up. **This is only safe if the twin's commitment is registered before secp256k1 is broken**, since an attacker who recovers the secp256k1 secret can then derive the twin too. Wallets should push users to register early.

The ML-DSA private key is the 32-byte FIPS 204 seed, the same size as a secp256k1 secret, so WIF-style export, Keychain storage and QR codes keep their size.

## 6. Costs

### 6.1 Size and throughput (the real cost)

Measured mainnet load, 28 Nov to 5 Dec 2026: about 520,000 transactions per day, **17 to 18 per block on average, peaks of about 250 per block**. The witness-set `maximum_block_size` is **65,536 bytes**; the protocol cap `HIVE_MAX_BLOCK_SIZE` is 2 MiB.

| If every transaction used | Extra per tx | Average block | Peak block (250 tx) | Extra chain growth |
|---|---|---|---|---|
| ML-DSA-44, key in every tx | ~3.67 KB | ~70 KB (over today's 64 KiB limit) | ~0.95 MB | ~1.9 GB/day, ~0.7 TB/year |
| FN-DSA-512, key in every tx | ~1.5 KB | ~31 KB | ~0.4 MB | ~0.8 GB/day |
| ML-DSA-44 with a key registry (sig only) | ~2.36 KB | ~46 KB | ~0.6 MB | ~1.2 GB/day |
| FN-DSA-512 with a key registry | ~0.6 KB | ~15 KB | ~0.15 MB | ~0.3 GB/day |

Signatures are random-looking and do not compress, so block log compression will not help. Consequences:

- **Witnesses must raise `maximum_block_size`** well before a large share of traffic is post-quantum signed. This is an existing witness parameter, so no code change is needed, but it is a governance step.
- **RC prices transaction size**, so a post-quantum signed vote would cost roughly 15 to 30 times more RC than today unless signature bytes get their own, cheaper RC price. Proposal: price the post-quantum extension at a separate rate (part of phase 1 before mainnet; not in the prototype).
- **Storage for nodes and HAF**: see the growth column. Because the extension is outside the transaction id, nodes could later drop post-quantum signatures from irreversible blocks (signature pruning), keeping only what the merkle root needs. That is an optional node feature, not consensus.

### 6.2 CPU

ML-DSA-44 verification (~68 µs portable C) costs about the same as secp256k1 public key recovery. hived already verifies signatures in its worker thread pool, and the post-quantum check runs in the same place. CPU is not the bottleneck; bytes are.

## 7. Implementation status (prototype)

| Area | Status |
|---|---|
| fc: ML-DSA-44 wrapper (`fc/crypto/pq_dsa.hpp`), vendored mldsa-native v2.1.0, deterministic signing, key wiping | done |
| protocol: key commitments, extension types, stripped digests, verification, `sign_pq`, key derivation | done |
| chain: raw-byte digest path, signature keys in the worker-thread cache, pending signature cap, hardfork gate | done |
| unit tests (`pq_signature_tests`, 6 cases) | done, see section 11 |
| cli_wallet / beekeeper signing with post-quantum keys | todo |
| RC: separate price for signature bytes | todo (design decision) |
| JSON schema / wax / HAF / hivemind handling of the new extension | todo |
| Python test-tools (testnet functional tests) | todo |
| FN-DSA as a second scheme | after FIPS 206 is final |

## 8. Roadmap

### 8.1 Phase 0: now, no hardfork

- Agree on the commitment format and key derivations (sections 5.1, 5.6) so wallets can start.
- Libraries (dhive, hive-tx, beem, wax) learn to recognise commitments and derive keys.
- Users and services can **already add a post-quantum commitment to their authorities** (hybrid "either key" form). It is inert until phase 1, but once phase 1 activates they are protected without acting again.

### 8.2 Phase 1: hardfork A (this prototype)

Post-quantum transaction signatures accepted. Wallets (Keychain, HiveSigner, HiveAuth, Ledger, Peak Vault) add signing. Witnesses raise `maximum_block_size` and the RC change ships.

### 8.3 Phase 2: hardfork B

- **Witness block signing**: a post-quantum signature in a block header extension, excluded from the signed header digest in the same way as in 5.2. Witnesses must move first, since a forged block signature attacks the whole chain.
- **Memos**: ML-KEM-768 (FIPS 203) key encapsulation for encrypted memos, with a post-quantum `memo_key` commitment and the 1,184-byte ML-KEM public key published once (for example in an account extension or a registry).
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
- **Supply chain**: the library is vendored at a tagged release (v2.1.0), unmodified, in a single compilation unit without the randomized API (no RNG dependency in consensus code).

## 10. Open questions

1. **Key registry?** Carrying the 1,312-byte public key in every transaction costs ~35% of the overhead. Alternative: a transaction that sets an authority (or the first use of a key) stores the public key in state, and later transactions carry only `(commitment, signature)`. That means less chain growth but about 1.3 KB of state per key.
2. **Falcon now or later?** FN-DSA halves the size again but FIPS 206 is still a draft and safe signing needs constant-time floating point. Proposal: ML-DSA-44 in phase 1, FN-DSA added when final.
3. **RC pricing of signature bytes**: what discount, and should it decline after the sunset?
4. **Dormant accounts at the sunset**: freeze forever, or allow a password-proof rescue indefinitely? What about accounts with balances but random keys?
5. **Sunset date**: tie it to NIST's 2035 "disallowed" date, or to an observed quantum milestone?
6. **Hardware wallets**: Ledger-class devices have little RAM and the ML-DSA-44 expanded secret key alone is 2.5 KB. Signing on such devices needs memory-optimised implementations and vendor work; this needs checking with Ledger app maintainers.

## 11. Prototype: how to build and test

See `README.md` for the exact commands. Unit tests added in `tests/unit/tests/pq_signature_tests.cpp`:

| Test | What it proves |
|---|---|
| `mldsa44_primitives` | deterministic keys and signatures; tampered message, signature, key or context all fail; commitments are tagged, distinct and round-trip through text and JSON; derived keys are deterministic and domain separated |
| `digests_exclude_pq_signatures` | for both legacy and HF26 packing: digest, id and sig_digest do not change when post-quantum signatures are added, the merkle digest does; the protocol path and the chain's raw-byte path agree; ECDSA and post-quantum keys are recovered together |
| `commitments_can_be_registered_before_the_hardfork` | phase 0 works on today's rules; post-quantum transactions are rejected before the hardfork even when an ECDSA signature would suffice; the pre-registered key signs alone after it |
| `pq_only_posting_authority` | a post-quantum-only posting authority works end to end through block production; the old ECDSA key, a foreign post-quantum key, a modified transaction, another chain id and a corrupted signature are all rejected |
| `hybrid_active_authority` | a threshold-2 ECDSA + post-quantum active authority rejects either key alone and accepts both; the transfer is applied |
| `pq_signature_limits` | duplicate keys, an empty extension and more than 16 signatures are rejected; a redundant post-quantum signature is tolerated like a redundant ECDSA one |

Results of the last run are in `README.md`.

## References

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST, August 2024; FIPS 206 (FN-DSA) draft.
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards.
- mldsa-native, PQ Code Package: https://github.com/pq-code-package/mldsa-native (v2.1.0).
- pibara, "Some ideas for a Quantum-Resistance roadmap for HIVE": https://peakd.com/hive-161707/@pibara/some-ideas-for-a-quantum-resistance-roadmap-for-hive
- pibara, "Proposal: Design and early-development libraries for (QR) hash-based signatures": https://hive.blog/hive-161707/@pibara/proposal-design-and-early-development-libraries-for-qr-hash-based-signatures
