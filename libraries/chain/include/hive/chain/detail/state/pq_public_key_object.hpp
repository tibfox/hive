#pragma once
#include <hive/chain/hive_fwd.hpp>
#include <hive/chain/hive_object_types.hpp>

#include <fc/crypto/pq_dsa.hpp>

namespace hive { namespace chain {

/**
  * @class pq_public_key_object
  * @brief Registry of post-quantum public keys (PROTOTYPE, see hive/protocol/pq_signatures.hpp).
  *
  * A 1312-byte ML-DSA-44 public key travels on chain once, in the pq_key_registration_extension of the first
  * transaction it signs. Applying that transaction stores it here, and later signatures name it by its 33-byte
  * commitment only. Entries are never removed: authorities may keep referring to a key for years.
  */
class pq_public_key_object : public object< pq_public_key_object_type, pq_public_key_object >
{
  CHAINBASE_OBJECT( pq_public_key_object );
public:
  CHAINBASE_DEFAULT_CONSTRUCTOR( pq_public_key_object )

  hive::protocol::public_key_type   commitment; ///< what authorities and signatures name the key by
  fc::pq::mldsa44::public_key_data  key;
  uint32_t                          registered_in_block = 0;

  CHAINBASE_UNPACK_CONSTRUCTOR( pq_public_key_object );
};

} } // hive::chain

FC_REFLECT( hive::chain::pq_public_key_object, (id)(commitment)(key)(registered_in_block) )
