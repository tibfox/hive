#include <hive/chain/detail/state/pq_public_key_object_multiindex.hpp>

#include <hive/chain/database.hpp>
#include <hive/chain/database_exceptions.hpp>
#include <hive/chain/full_block.hpp>
#include <hive/chain/index.hpp>
#include <hive/protocol/hardfork.hpp>
#include <hive/protocol/pq_signatures.hpp>
#include <chainbase/chainbase.inl>

#include <hive/chain/util/type_registrar_definition.hpp>

namespace hive { namespace chain {

using hive::protocol::public_key_type;

void initialize_core_indexes_14( database& db )
{
  HIVE_ADD_CORE_INDEX( db, pq_public_key_index );
}

std::optional< fc::pq::mldsa44::public_key_data > database::find_pq_public_key( const public_key_type& commitment ) const
{
  const auto* key = find< pq_public_key_object, by_pq_commitment >( commitment );
  if( key == nullptr )
    return std::optional< fc::pq::mldsa44::public_key_data >();
  return key->key;
}

void database::register_pq_public_keys( const signed_transaction& trx )
{
  // runs whatever the skip flags: the registry is consensus state and must be rebuilt by a replay, also from a block
  // log whose post-quantum signatures were pruned (registrations are not pruned)
  const hive::protocol::pq_key_registration_extension* reg = hive::protocol::find_pq_key_registrations( trx );
  if( reg == nullptr )
    return;
  for( const hive::protocol::pq_public_key& k : reg->keys )
  {
    const public_key_type commitment = hive::protocol::pq_key_commitment( k );
    // registering a key that is already known is allowed (two transactions racing to be first), and changes nothing
    if( find< pq_public_key_object, by_pq_commitment >( commitment ) != nullptr )
      continue;
    create< pq_public_key_object >( [&]( pq_public_key_object& o )
    {
      o.commitment = commitment;
      o.key = k.get< hive::protocol::mldsa44_public_key >().key;
      o.registered_in_block = _current_block_num;
    } );
  }
}

void database::verify_registered_pq_signatures( const full_transaction_type& full_transaction,
                                                 flat_set< public_key_type >& signature_keys ) const
{
  const hive::protocol::pq_key_lookup lookup = [this]( const public_key_type& commitment )
  {
    return find_pq_public_key( commitment );
  };
  hive::protocol::add_pq_signature_keys( full_transaction.get_transaction(), full_transaction.get_sig_digest(),
                                         signature_keys, &lookup );
}

void database::validate_pq_witness_root( const full_block_type& full_block, uint32_t skip ) const
{
  const signed_block& block = full_block.get_block();

  const checksum_type* declared = nullptr;
  for( const auto& e : block.extensions )
    if( e.which() == hive::protocol::block_header_extensions::tag< hive::protocol::pq_witness_root >::value )
      declared = &e.get< hive::protocol::pq_witness_root >().merkle_root;

  const std::optional< checksum_type > actual = full_block_type::compute_pq_witness_root( full_block.get_full_transactions() );

  if( actual )
  {
    // Every failure here is a block_body_mismatch_exception: the header, block id and transaction merkle root do not
    // cover post-quantum signatures, so a bad copy says nothing about the block itself. The node blames only the peer
    // that sent this copy and fetches the block again elsewhere, instead of remembering the id as invalid.
    HIVE_ASSERT( declared != nullptr, block_body_mismatch_exception,
      "Block ${n} carries post-quantum signatures but no pq_witness_root header extension", ("n", full_block.get_block_num()) );
    HIVE_ASSERT( *declared == *actual, block_body_mismatch_exception,
      "Post-quantum signatures of block ${n} do not match its pq_witness_root: altered or partially pruned",
      ("n", full_block.get_block_num())("declared", *declared)("actual", *actual) );
  }
  else if( declared != nullptr )
  {
    // the block committed to post-quantum signatures that it no longer carries: a block log with pruned signatures.
    // Fine when signatures are not checked anyway (replay, sync below a checkpoint), never for a live block.
    HIVE_ASSERT( skip & skip_transaction_signatures, block_body_mismatch_exception,
      "Block ${n} commits to post-quantum signatures that it does not carry (pruned); it can only be applied "
      "without signature checks (replay, or sync below a checkpoint)", ("n", full_block.get_block_num()) );
  }
}

} }

HIVE_DEFINE_TYPE_REGISTRAR_REGISTER_TYPE(hive::chain::pq_public_key_index)

// Explicit template instantiations for chainbase::database methods
template const chainbase::generic_index<hive::chain::pq_public_key_index>& chainbase::database::get_index<hive::chain::pq_public_key_index>() const;
template chainbase::generic_index<hive::chain::pq_public_key_index>& chainbase::database::get_mutable_index<hive::chain::pq_public_key_index>();
