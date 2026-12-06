#include <hive/protocol/block.hpp>
#include <hive/protocol/merkle.hpp>
#include <fc/io/raw.hpp>
#include <fc/bitutil.hpp>
#include <algorithm>

namespace hive { namespace protocol {
  digest_type block_header::legacy_digest()const
  {
    hive::protocol::serialization_mode_controller::pack_guard guard( hive::protocol::pack_type::legacy );
    return digest_type::hash(*this);
  }

  namespace
  {
    template< typename Extension >
    const Extension* find_header_extension( const block_header& header )
    {
      for( const auto& e : header.extensions )
        if( e.which() == block_header_extensions::tag< Extension >::value )
          return &e.get< Extension >();
      return nullptr;
    }
  }

  const pq_block_signer* find_pq_block_signer( const block_header& header )
  {
    return find_header_extension< pq_block_signer >( header );
  }

  const pq_block_signature* find_pq_block_signature( const block_header& header )
  {
    return find_header_extension< pq_block_signature >( header );
  }

  signed_block_header strip_pq_block_signature( const signed_block_header& header )
  {
    signed_block_header result( header );
    result.extensions.clear();
    for( const auto& e : header.extensions )
      if( e.which() != block_header_extensions::tag< pq_block_signature >::value )
        result.extensions.insert( e );
    return result;
  }

  uint32_t block_header::num_from_id(const block_id_type& id)
  {
    return fc::endian_reverse_u32(id._hash[0]);
  }

  // just here for unit tests, actual function is in full_block
  checksum_type signed_block::legacy_calculate_merkle_root()const
  {
    vector<digest_type> ids;
    ids.resize( transactions.size() );
    for( uint32_t i = 0; i < transactions.size(); ++i )
      ids[i] = transactions[i].merkle_digest(hive::protocol::pack_type::legacy);

    return calculate_merkle_root( std::move( ids ) );
  }

} } // hive::protocol
