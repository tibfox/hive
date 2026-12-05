#pragma once

#include <hive/protocol/types.hpp>

#include <fc/crypto/pq_dsa.hpp>
#include <fc/static_variant.hpp>

/**
 * PROPOSAL / PROTOTYPE: post-quantum transaction signatures (ML-DSA-44, FIPS 204).
 *
 * Design in short (see doc/pq-signatures.md for the full proposal):
 *
 * 1. Keys. A post-quantum key appears in authorities as a 33-byte *key commitment* stored in an ordinary
 *    public_key_type: byte 0 is a scheme tag that no secp256k1 key can have (compressed points start with
 *    0x02/0x03), bytes 1..32 are sha256( tag || ML-DSA public key ). Authorities, account_update, the binary
 *    and JSON formats and every API that lists keys stay unchanged, and the 1312-byte public key is not
 *    stored in state.
 *
 * 2. Signatures. ML-DSA signatures cannot recover their public key, so a transaction carries
 *    ( public key, signature ) pairs in a transaction extension. The extension is excluded from the
 *    transaction digest, id and signature digest ("segwit-style"): signers sign the same bytes as before,
 *    the id does not depend on signatures, and every transaction without post-quantum signatures keeps
 *    byte-identical digests. The block merkle root still commits to the whole transaction, signatures included.
 *
 * 3. Verification. Each valid pair contributes its key commitment to the set of signature keys, next to the
 *    keys recovered from secp256k1 signatures. Authority checking is untouched: a commitment in key_auths
 *    simply matches like any other key, so hybrid (ECDSA + ML-DSA) and multisig authorities work as is.
 */

namespace hive { namespace protocol {

  struct transaction;
  struct signed_transaction;

  /// byte 0 of a key commitment for an ML-DSA-44 key
  constexpr uint8_t HIVE_PQ_KEY_TAG_MLDSA44 = 0x10;

  /// FIPS 204 context string bound into every transaction signature (domain separation from other uses of the key)
  constexpr const char* HIVE_PQ_TRANSACTION_SIGNATURE_CONTEXT = "hive-transaction-v1";

  /// most post-quantum signatures one transaction may carry (a transaction is at most 64 KiB, one pair is ~3.7 KiB)
  constexpr size_t HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION = 16;

  struct mldsa44_signature
  {
    fc::pq::mldsa44::public_key_data public_key;
    fc::pq::mldsa44::signature_data  signature;
  };

  /// one post-quantum signature; a static_variant so later schemes (e.g. Falcon/FN-DSA, SLH-DSA) can be added
  typedef fc::static_variant< mldsa44_signature > pq_signature;

  struct pq_signatures_extension
  {
    vector< pq_signature > signatures;
  };

  /// transaction-level extensions (was extensions_type, i.e. only void_t; binary compatible with it)
  typedef fc::static_variant<
    void_t,
    pq_signatures_extension
    > transaction_extension;

  typedef flat_set< transaction_extension > transaction_extensions_type;

  /// Private key of an ML-DSA-44 key: the 32-byte FIPS 204 key generation seed.
  typedef fc::sha256 pq_private_key_type;

  /// key commitment for an ML-DSA-44 public key (what goes into key_auths)
  public_key_type pq_key_commitment( const fc::pq::mldsa44::public_key_data& key );
  /// key commitment for the public key of an ML-DSA-44 private key
  public_key_type pq_key_commitment( const pq_private_key_type& key );

  /// true for a post-quantum key commitment, false for a secp256k1 key
  bool is_pq_key_commitment( const public_key_type& key );

  /**
   * Deterministic ML-DSA-44 key derived from an existing secp256k1 private key ("post-quantum twin").
   * Lets wallets offer the upgrade without a new secret to back up. Must be registered on chain before
   * secp256k1 is broken: once it is, the secp256k1 key and therefore its twin are known to the attacker.
   */
  pq_private_key_type derive_pq_private_key( const fc::ecc::private_key& key );

  /// Deterministic ML-DSA-44 key derived from a Hive master password, like the role keys (name + role + password).
  pq_private_key_type derive_pq_private_key( const std::string& account, const std::string& role, const std::string& password );

  /// the post-quantum signatures extension of trx, or nullptr
  const pq_signatures_extension* find_pq_signatures( const transaction& trx );
  bool has_pq_signatures( const transaction& trx );
  size_t pq_signature_count( const transaction& trx );

  /// trx without its post-quantum signatures extension: the part that is hashed into digest, id and signature digest
  transaction strip_pq_signatures( const transaction& trx );

  /// structural checks (no signature verification): non-empty, within the per-transaction limit
  void validate_pq_signatures( const transaction& trx );

  /**
   * Verifies every post-quantum signature of trx against sig_digest and inserts the matching key commitments into
   * keys. Throws on an invalid signature or a key that is already in keys (duplicate signature).
   */
  void add_pq_signature_keys( const transaction& trx, const digest_type& sig_digest, flat_set< public_key_type >& keys );

  /// Signs trx with an ML-DSA-44 key: appends ( public key, signature ) to its post-quantum signatures extension.
  void sign_pq( signed_transaction& trx, const pq_private_key_type& key, const chain_id_type& chain_id, pack_type pack );

} } // hive::protocol

FC_REFLECT( hive::protocol::mldsa44_signature, (public_key)(signature) )
FC_REFLECT_TYPENAME( hive::protocol::pq_signature )
FC_REFLECT( hive::protocol::pq_signatures_extension, (signatures) )
FC_REFLECT_TYPENAME( hive::protocol::transaction_extension )
