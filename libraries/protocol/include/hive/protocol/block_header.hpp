#pragma once
#include <hive/protocol/base.hpp>
#include <hive/protocol/operation_util.hpp>
#include <hive/protocol/pq_signatures.hpp>

namespace hive { namespace protocol {

  // Merkle root of all state stamps collected since the previous stamp-carrying block
  // (see hive::chain::state_stamp_data_object). Present only in blocks produced since HF29.
  struct state_stamp
  {
    checksum_type merkle_root;
  };

  // Merkle root over the hashes of the whole transactions of the block, post-quantum signatures included (leaves:
  // signed_transaction::witness_digest()). The transaction merkle root leaves those signatures out so that nodes can
  // prune them; this commits to them instead. Present exactly when the block carries post-quantum signatures, or
  // carried them before they were pruned (see hive/protocol/pq_signatures.hpp).
  struct pq_witness_root
  {
    checksum_type merkle_root;
  };

  typedef static_variant<
    void_t,
    version,                // Normal witness version reporting, for diagnostics and voting
    hardfork_version_vote,  // Voting for the next hardfork to trigger
    state_stamp,            // Merkle root of arbitrary consensus-state stamps (since HF29)
    pq_witness_root,        // Commitment to the block's post-quantum signatures (with HIVE_HARDFORK_1_29_PQ_SIGNATURES)
    pq_block_signer,        // Post-quantum key the producer signs with (HIVE_HARDFORK_1_29_PQ_SIGNATURES)
    pq_block_signature      // Producer signature by that key: not part of digest and block id, prunable
  > block_header_extensions;

  typedef flat_set< block_header_extensions > block_header_extensions_type;

  struct block_header
  {
    digest_type                   legacy_digest()const; // was: digest, use instead full_block_type::get_digest()
    block_id_type                 previous;
    uint32_t                      block_num()const { return num_from_id(previous) + 1; }
    fc::time_point_sec            timestamp;
    string                        witness;
    checksum_type                 transaction_merkle_root;
    block_header_extensions_type  extensions;

    static uint32_t num_from_id(const block_id_type& id);
  };

  struct signed_block_header : public block_header
  {
    signature_type             witness_signature;
  };

  /// the pq_block_signer / pq_block_signature header extension of header, or nullptr
  const pq_block_signer* find_pq_block_signer( const block_header& header );
  const pq_block_signature* find_pq_block_signature( const block_header& header );
  /// header without its pq_block_signature extension: what digest and block id are computed from
  signed_block_header strip_pq_block_signature( const signed_block_header& header );


} } // hive::protocol

namespace fc {

using hive::protocol::block_header_extensions;
template<>
struct serialization_functor< block_header_extensions >
{
  bool operator()( const fc::variant& v, block_header_extensions& s ) const
  {
    return extended_serialization_functor< block_header_extensions >().serialize( v, s );
  }
};

template<>
struct variant_creator_functor< block_header_extensions >
{
  template<typename T>
  fc::variant operator()( const T& v ) const
  {
    return extended_variant_creator_functor< block_header_extensions >().create( v, block_header_extensions::tag<T>::value );
  }
};

}

FC_REFLECT_TYPENAME( hive::protocol::block_header_extensions )

FC_REFLECT( hive::protocol::state_stamp, (merkle_root) )
FC_REFLECT( hive::protocol::pq_witness_root, (merkle_root) )
FC_REFLECT( hive::protocol::block_header, (previous)(timestamp)(witness)(transaction_merkle_root)(extensions) )
FC_REFLECT_DERIVED( hive::protocol::signed_block_header, (hive::protocol::block_header), (witness_signature) )
