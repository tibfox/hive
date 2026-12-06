#pragma once

#include <hive/protocol/types.hpp>

#include <fc/crypto/pq_dsa.hpp>
#include <fc/crypto/pq_kem.hpp>
#include <fc/static_variant.hpp>

#include <functional>
#include <optional>

/**
 * PROPOSAL / PROTOTYPE: post-quantum transaction signatures (ML-DSA-44, FIPS 204).
 *
 * Design in short (see doc/pq-signatures.md for the full proposal):
 *
 * 1. Keys. A post-quantum key appears in authorities as a 33-byte *key commitment* stored in an ordinary
 *    public_key_type: byte 0 is a scheme tag that no secp256k1 key can have (compressed points start with
 *    0x02/0x03), bytes 1..32 are sha256( tag || ML-DSA public key ). Authorities, account_update, the binary
 *    and JSON formats and every API that lists keys stay unchanged.
 *
 * 2. Key registry. The 1312-byte public key travels once: the first transaction a key signs carries it in a
 *    pq_key_registration_extension (signed, permanent). Applying the transaction stores the key in state
 *    (pq_public_key_object); later signatures name the key by commitment only.
 *
 * 3. Signers and signatures. A transaction lists the commitments of its post-quantum signers in a
 *    pq_signers_extension (permanent, 33 bytes each, like an ECDSA signature today) and carries the signatures, in
 *    the same order, in a pq_signatures_extension ("witness"). Neither is part of the transaction digest, id or
 *    signature digest. The signer list is in the block's transaction merkle root; the signatures are not, they are
 *    committed to by a separate pq_witness_root block header extension, so nodes can drop them from old blocks
 *    (prune) and every block still verifies against its header.
 *
 * 4. Weight. Signature bytes count 1/HIVE_PQ_WITNESS_SCALE_FACTOR toward maximum_block_size, the transaction size
 *    limit and RC. Their size is derived from the permanent signer list (each scheme has a fixed signature size),
 *    so weight and RC come out the same whether a node applies a block live or replays it with signatures pruned.
 *
 * 5. Verification. Each valid signature contributes its key commitment to the set of signature keys, next to the
 *    keys recovered from secp256k1 signatures. Authority checking is untouched: a commitment in key_auths
 *    simply matches like any other key, so hybrid (ECDSA + ML-DSA) and multisig authorities work as is.
 *
 * The other uses of keys follow the same pattern, each with its own FIPS 204 context string, so a signature made
 * for one purpose can never be passed off as one for another:
 *
 * 6. Messages (log in with Hive, proofs of account ownership): pq_message_signature over a 32-byte digest, context
 *    "hive-message-v1". It names the signer by commitment and can carry the public key, so it verifies also for a key
 *    that is not registered yet, and without a node.
 *
 * 7. Encrypted memos: a memo key can be the commitment (tag 0x20) of an ML-KEM-768 (FIPS 203) key, registered like
 *    a signing key. Memos to such a key are encrypted with a key encapsulated to it (see hive/protocol/crypto_memo.hpp).
 *
 * 8. Blocks: a witness signing key can be an ML-DSA-44 commitment. The block names it in a pq_block_signer header
 *    extension (part of the digest and the block id, like the transaction signer list) and carries the signature and
 *    the public key in a pq_block_signature header extension (context "hive-block-v1"), which is left out of the
 *    digest and the block id, so it can be pruned like transaction signatures. Its witness_signature is all zero.
 */

namespace hive { namespace protocol {

  struct transaction;
  struct signed_transaction;
  struct signed_block;

  /// byte 0 of a key commitment for an ML-DSA-44 (signing) key
  constexpr uint8_t HIVE_PQ_KEY_TAG_MLDSA44 = 0x10;
  /// byte 0 of a key commitment for an ML-KEM-768 (memo encryption) key
  constexpr uint8_t HIVE_PQ_KEY_TAG_MLKEM768 = 0x20;

  /// FIPS 204 context string bound into every transaction signature (domain separation from other uses of the key)
  constexpr const char* HIVE_PQ_TRANSACTION_SIGNATURE_CONTEXT = "hive-transaction-v1";
  /// FIPS 204 context string of message signatures (pq_message_signature)
  constexpr const char* HIVE_PQ_MESSAGE_SIGNATURE_CONTEXT = "hive-message-v1";
  /// FIPS 204 context string of block signatures (pq_block_signature)
  constexpr const char* HIVE_PQ_BLOCK_SIGNATURE_CONTEXT = "hive-block-v1";

  /// most post-quantum signatures (and key registrations) one transaction may carry
  constexpr size_t HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION = 16;

  /// witness (prunable signature) bytes count 1/HIVE_PQ_WITNESS_SCALE_FACTOR toward block size, transaction size and RC
  constexpr size_t HIVE_PQ_WITNESS_SCALE_FACTOR = 4;

  /// ML-DSA-44 signature; the signer is the key at the same position in the pq_signers_extension
  struct mldsa44_signature
  {
    fc::pq::mldsa44::signature_data  signature;
  };

  /// one post-quantum signature; a static_variant so later schemes (e.g. Falcon/FN-DSA, SLH-DSA) can be added
  typedef fc::static_variant< mldsa44_signature > pq_signature;

  /// witness data: excluded from digest, id, signature digest and transaction merkle root, prunable
  struct pq_signatures_extension
  {
    vector< pq_signature > signatures;
  };

  /// commitments of the post-quantum signers, in signature order: permanent, not signed (like ECDSA signatures)
  struct pq_signers_extension
  {
    vector< public_key_type > keys;
  };

  struct mldsa44_public_key
  {
    fc::pq::mldsa44::public_key_data key;
  };

  /// encapsulation key of a post-quantum memo key
  struct mlkem768_public_key
  {
    fc::pq::mlkem768::public_key_data key;
  };

  typedef fc::static_variant< mldsa44_public_key, mlkem768_public_key > pq_public_key;

  /**
   * Keys used for the first time: signed, permanent, stored in the key registry when the transaction is applied.
   * A signing key has to sign the transaction that registers it (proof of possession). A memo key cannot sign; its
   * registration needs no proof, because the registry is content-addressed: an entry only ever matches the
   * commitment of exactly that key.
   */
  struct pq_key_registration_extension
  {
    vector< pq_public_key > keys;
  };

  /// transaction-level extensions (was extensions_type, i.e. only void_t; binary compatible with it)
  typedef fc::static_variant<
    void_t,
    pq_signatures_extension,
    pq_key_registration_extension,
    pq_signers_extension
    > transaction_extension;

  typedef flat_set< transaction_extension > transaction_extensions_type;

  /// Private key of an ML-DSA-44 key: the 32-byte FIPS 204 key generation seed.
  typedef fc::sha256 pq_private_key_type;
  /// Private key of an ML-KEM-768 memo key: a 32-byte seed (see fc/crypto/pq_kem.hpp).
  typedef fc::sha256 pq_memo_private_key_type;

  /**
   * A message signature (log in with Hive, proof of account ownership): ML-DSA-44 over a 32-byte digest, usually
   * sha256 of the message, with context "hive-message-v1". The public key travels along when the signer chooses
   * (needed for a key that is not registered yet, or a verifier without access to a node); otherwise the verifier
   * looks it up in the key registry by commitment. As text it is the hex of its binary form.
   */
  struct pq_message_signature
  {
    public_key_type                 signer;
    std::optional< pq_public_key >  key;
    pq_signature                    signature;
  };

  /// The post-quantum key a block is signed with (header extension, part of the block digest and id). Swapping the
  /// signature for one by another key would change the block id, so a bad signature is always a bad copy.
  struct pq_block_signer
  {
    public_key_type key;
  };

  /// Signature of a block whose witness signing key is an ML-DSA-44 commitment, with the public key (so any node
  /// can check it without state, also in worker threads). A header extension that is not part of the block digest
  /// nor of the block id: it can be pruned like transaction signatures.
  struct pq_block_signature
  {
    pq_public_key  key;
    pq_signature   signature;
  };

  /// Looks a registered key up by commitment; empty optional when the key is not registered.
  typedef std::function< std::optional< fc::pq::mldsa44::public_key_data >( const public_key_type& ) > pq_key_lookup;

  /// key commitment for an ML-DSA-44 public key (what goes into key_auths)
  public_key_type pq_key_commitment( const fc::pq::mldsa44::public_key_data& key );
  /// key commitment for the public key of an ML-DSA-44 private key
  public_key_type pq_key_commitment( const pq_private_key_type& key );
  /// key commitment for an ML-KEM-768 public key (what goes into memo_key)
  public_key_type pq_memo_key_commitment( const fc::pq::mlkem768::public_key_data& key );
  /// key commitment for the public key of an ML-KEM-768 private key
  public_key_type pq_memo_key_commitment( const pq_memo_private_key_type& key );
  public_key_type pq_key_commitment( const pq_public_key& key );

  /// true for a post-quantum signing key commitment (ML-DSA-44), false for a secp256k1 key or a memo key commitment
  bool is_pq_key_commitment( const public_key_type& key );
  /// true for a post-quantum memo key commitment (ML-KEM-768)
  bool is_pq_memo_key_commitment( const public_key_type& key );
  /// true for any post-quantum key commitment
  bool is_any_pq_key_commitment( const public_key_type& key );

  /**
   * Deterministic ML-DSA-44 key derived from an existing secp256k1 private key ("post-quantum twin").
   * Lets wallets offer the upgrade without a new secret to back up. Must be registered on chain before
   * secp256k1 is broken: once it is, the secp256k1 key and therefore its twin are known to the attacker.
   */
  pq_private_key_type derive_pq_private_key( const fc::ecc::private_key& key );

  /// Deterministic ML-DSA-44 key derived from a Hive master password, like the role keys (name + role + password).
  pq_private_key_type derive_pq_private_key( const std::string& account, const std::string& role, const std::string& password );

  /// Deterministic ML-KEM-768 memo key derived from a Hive master password (role "memo").
  pq_memo_private_key_type derive_pq_memo_private_key( const std::string& account, const std::string& password );
  /// Deterministic ML-KEM-768 memo key derived from an existing secp256k1 memo key ("post-quantum twin").
  pq_memo_private_key_type derive_pq_memo_private_key( const fc::ecc::private_key& key );

  /// the post-quantum signatures (witness) extension of trx, or nullptr
  const pq_signatures_extension* find_pq_signatures( const transaction& trx );
  /// true if trx carries post-quantum signatures (witness), false also for a pruned transaction
  bool has_pq_signatures( const transaction& trx );
  /// the post-quantum signer list of trx, or nullptr
  const pq_signers_extension* find_pq_signers( const transaction& trx );
  /// number of post-quantum signers (permanent: also known for a pruned transaction)
  size_t pq_signature_count( const transaction& trx );
  /// the key registration extension of trx, or nullptr
  const pq_key_registration_extension* find_pq_key_registrations( const transaction& trx );
  size_t pq_key_registration_count( const transaction& trx );
  /// true if trx carries any post-quantum extension (signers, signatures or key registrations)
  bool has_pq_extensions( const transaction& trx );

  /// true if any post-quantum signer of trx is a key that trx does not register itself
  bool pq_signatures_need_registry( const transaction& trx );

  /// trx without its post-quantum signatures: what a pruning node keeps, hashed into the transaction merkle root
  transaction strip_pq_signatures( const transaction& trx );
  /// trx without post-quantum signatures and signer list: what is hashed into digest, id and signature digest
  transaction strip_pq_signing_data( const transaction& trx );
  /// true if digest, id and signature digest have to be computed from strip_pq_signing_data( trx )
  bool has_pq_signing_data( const transaction& trx );

  /// packed size of the post-quantum signatures extension trx carries, 0 without one (or when pruned)
  size_t pq_witness_size( const transaction& trx );
  /// packed size of the post-quantum signatures extension that the signer list of trx requires (also when pruned)
  size_t pq_declared_witness_size( const transaction& trx );

  /// size counted toward limits and RC: packed size without the witness bytes present, plus the declared witness
  /// size divided by HIVE_PQ_WITNESS_SCALE_FACTOR (rounded up). The same for a transaction and its pruned copy.
  size_t pq_weight( size_t packed_size, size_t present_witness_size, size_t declared_witness_size );

  /// structural checks (no signature verification): counts, limits, schemes, duplicates, signatures match signers
  void validate_pq_signatures( const transaction& trx );

  /**
   * Verifies post-quantum signatures of trx against sig_digest and inserts the signer commitments into keys.
   * Throws on an invalid or missing (pruned) signature, or a key already in keys (duplicate signature).
   *
   * - registry == nullptr: checks the signatures whose key trx registers itself and skips the others (no state
   *   needed, so this runs in worker threads); returns false if any was skipped.
   * - registry != nullptr: checks only the signatures whose key trx does NOT register, looking the key up in the
   *   registry; throws if it is not registered. Returns true.
   */
  bool add_pq_signature_keys( const transaction& trx, const digest_type& sig_digest, flat_set< public_key_type >& keys,
                              const pq_key_lookup* registry = nullptr );

  /// Adds the public key of key to trx's key registrations (call before signing: registrations are signed data).
  void register_pq_key( signed_transaction& trx, const pq_private_key_type& key );
  /// Adds a memo (ML-KEM-768) public key to trx's key registrations.
  void register_pq_memo_key( signed_transaction& trx, const fc::pq::mlkem768::public_key_data& key );

  /// Signs trx with an ML-DSA-44 key: appends the commitment to its signer list and the signature to its signatures.
  void sign_pq( signed_transaction& trx, const pq_private_key_type& key, const chain_id_type& chain_id, pack_type pack );

  /// Signs a 32-byte digest (usually sha256 of a message) with an ML-DSA-44 key, context "hive-message-v1".
  pq_message_signature sign_pq_message( const digest_type& digest, const pq_private_key_type& key, bool include_public_key );

  /**
   * Checks a message signature and returns the signer commitment. The public key is the one the signature carries
   * (checked against the commitment) or, without one, the one registry finds. Throws when the key is unknown or the
   * signature is invalid.
   */
  public_key_type verify_pq_message( const digest_type& digest, const pq_message_signature& signature,
                                     const pq_key_lookup* registry = nullptr );

  /// text form of a message signature (hex of the binary form) and back
  std::string pq_message_signature_to_string( const pq_message_signature& signature );
  pq_message_signature pq_message_signature_from_string( const std::string& text );

  /// Signature of a block digest with an ML-DSA-44 key, context "hive-block-v1"
  pq_block_signature sign_pq_block( const digest_type& block_digest, const pq_private_key_type& key );
  /// Checks a block signature against the block digest; returns the commitment of the signing key. Throws if invalid.
  public_key_type verify_pq_block_signature( const digest_type& block_digest, const pq_block_signature& signature );

  /// true if any transaction of block carries post-quantum signatures
  bool block_has_pq_signatures( const signed_block& block );

  /**
   * The block with all post-quantum signatures dropped (what a pruning node keeps). Header, block id and transaction
   * merkle root are unchanged; only the pq_witness_root can no longer be checked.
   */
  signed_block strip_pq_signatures( const signed_block& block );

} } // hive::protocol

namespace fc
{
  /// in JSON a message signature is the hex of its binary form, like a secp256k1 signature
  void to_variant( const hive::protocol::pq_message_signature& sig, fc::variant& v );
  void from_variant( const fc::variant& v, hive::protocol::pq_message_signature& sig );
}

FC_REFLECT( hive::protocol::mldsa44_signature, (signature) )
FC_REFLECT_TYPENAME( hive::protocol::pq_signature )
FC_REFLECT( hive::protocol::pq_signatures_extension, (signatures) )
FC_REFLECT( hive::protocol::pq_signers_extension, (keys) )
FC_REFLECT( hive::protocol::mldsa44_public_key, (key) )
FC_REFLECT( hive::protocol::mlkem768_public_key, (key) )
FC_REFLECT_TYPENAME( hive::protocol::pq_public_key )
FC_REFLECT( hive::protocol::pq_message_signature, (signer)(key)(signature) )
FC_REFLECT( hive::protocol::pq_block_signer, (key) )
FC_REFLECT( hive::protocol::pq_block_signature, (key)(signature) )
FC_REFLECT( hive::protocol::pq_key_registration_extension, (keys) )
FC_REFLECT_TYPENAME( hive::protocol::transaction_extension )
