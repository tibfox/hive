#pragma once
#include <hive/chain/hive_fwd.hpp>
#include <hive/chain/hive_object_types.hpp>

#include <hive/protocol/pq_signatures.hpp>

namespace hive { namespace chain {

/**
  * @class pq_public_key_object
  * @brief Registry of post-quantum public keys (PROTOTYPE, see hive/protocol/pq_signatures.hpp).
  *
  * A 1312-byte ML-DSA-44 public key travels on chain once, in the pq_key_registration_extension of the first
  * transaction it signs (a 1184-byte ML-KEM-768 memo key in any transaction, usually the one making it the memo key). Applying that transaction stores it here, and later signatures name it by its 33-byte
  * commitment only. Entries are never removed: authorities may keep referring to a key for years.
  */
class pq_public_key_object : public object< pq_public_key_object_type, pq_public_key_object >
{
  CHAINBASE_OBJECT( pq_public_key_object );
public:
  CHAINBASE_DEFAULT_CONSTRUCTOR( pq_public_key_object )

  hive::protocol::public_key_type   commitment; ///< what authorities, signatures and memo keys name the key by
  hive::protocol::pq_public_key     key;        ///< ML-DSA-44 signing key or ML-KEM-768 memo key
  uint32_t                          registered_in_block = 0;

  CHAINBASE_UNPACK_CONSTRUCTOR( pq_public_key_object );
};

} } // hive::chain

FC_REFLECT( hive::chain::pq_public_key_object, (id)(commitment)(key)(registered_in_block) )
