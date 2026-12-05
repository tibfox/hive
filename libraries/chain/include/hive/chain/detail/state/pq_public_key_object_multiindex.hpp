#pragma once
#include <hive/chain/detail/state/pq_public_key_object.hpp>

namespace hive { namespace chain {

  struct by_pq_commitment {};
  typedef multi_index_container<
    pq_public_key_object,
    indexed_by<
      ordered_unique< tag< by_id >,
        const_mem_fun< pq_public_key_object, pq_public_key_object::id_type, &pq_public_key_object::get_id > >,
      ordered_unique< tag< by_pq_commitment >,
        member< pq_public_key_object, hive::protocol::public_key_type, &pq_public_key_object::commitment > >
    >,
    multi_index_allocator< pq_public_key_object >
  > pq_public_key_index;

} } // hive::chain

CHAINBASE_SET_INDEX_TYPE( hive::chain::pq_public_key_object, hive::chain::pq_public_key_index )
