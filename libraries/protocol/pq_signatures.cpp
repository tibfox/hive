#include <hive/protocol/pq_signatures.hpp>
#include <hive/protocol/transaction.hpp>
#include <hive/protocol/block.hpp>
#include <hive/protocol/exceptions.hpp>

#include <fc/io/raw.hpp>

#include <algorithm>
#include <cstring>

namespace hive { namespace protocol {

namespace
{
  const std::string& signature_context()
  {
    static const std::string context( HIVE_PQ_TRANSACTION_SIGNATURE_CONTEXT );
    return context;
  }

  bool is_pq_signatures_extension( const transaction_extension& e )
  {
    return e.which() == transaction_extension::tag< pq_signatures_extension >::value;
  }

  bool is_pq_key_registration_extension( const transaction_extension& e )
  {
    return e.which() == transaction_extension::tag< pq_key_registration_extension >::value;
  }

  const fc::pq::mldsa44::public_key_data& mldsa44_key( const pq_public_key& key )
  {
    FC_ASSERT( key.which() == pq_public_key::tag< mldsa44_public_key >::value, "Unknown post-quantum key scheme" );
    return key.get< mldsa44_public_key >().key;
  }

  /// commitment -> public key for the keys trx registers itself
  flat_map< public_key_type, const fc::pq::mldsa44::public_key_data* > registered_in( const transaction& trx )
  {
    flat_map< public_key_type, const fc::pq::mldsa44::public_key_data* > result;
    if( const pq_key_registration_extension* reg = find_pq_key_registrations( trx ) )
      for( const pq_public_key& k : reg->keys )
        result[ pq_key_commitment( k ) ] = &mldsa44_key( k );
    return result;
  }

  const mldsa44_signature& mldsa44_sig( const pq_signature& s )
  {
    FC_ASSERT( s.which() == pq_signature::tag< mldsa44_signature >::value, "Unknown post-quantum signature scheme" );
    return s.get< mldsa44_signature >();
  }

  transaction_extensions_type extensions_without_pq_signatures( const transaction_extensions_type& extensions )
  {
    transaction_extensions_type result;
    for( const auto& e : extensions )
      if( !is_pq_signatures_extension( e ) )
        result.insert( e );
    return result;
  }
}

public_key_type pq_key_commitment( const fc::pq::mldsa44::public_key_data& key )
{
  const char tag = (char)HIVE_PQ_KEY_TAG_MLDSA44;
  fc::sha256::encoder enc;
  enc.write( &tag, 1 );
  enc.write( key.data, key.size() );
  const fc::sha256 h = enc.result();

  fc::ecc::public_key_data data;
  static_assert( sizeof( data.data ) == 1 + sizeof( h._hash ), "a key commitment is a tag byte and a sha256" );
  data.data[0] = tag;
  memcpy( data.data + 1, h.data(), h.data_size() );
  return public_key_type( data );
}

public_key_type pq_key_commitment( const pq_private_key_type& key )
{
  return pq_key_commitment( fc::pq::mldsa44::public_key_from_seed( key ) );
}

public_key_type pq_key_commitment( const pq_public_key& key )
{
  return pq_key_commitment( mldsa44_key( key ) );
}

bool is_pq_key_commitment( const public_key_type& key )
{
  return (uint8_t)key.key_data.data[0] == HIVE_PQ_KEY_TAG_MLDSA44;
}

pq_private_key_type derive_pq_private_key( const fc::ecc::private_key& key )
{
  static const std::string domain( "hive-pq-mldsa44-twin-v1" );
  fc::sha256::encoder enc;
  enc.write( domain.data(), domain.size() );
  const fc::sha256 secret = key.get_secret();
  enc.write( secret.data(), secret.data_size() );
  return enc.result();
}

pq_private_key_type derive_pq_private_key( const std::string& account, const std::string& role, const std::string& password )
{
  // the secp256k1 role key is sha256( account + role + password ); the post-quantum seed uses a separate domain so
  // that knowing the secp256k1 key (which a quantum attacker will) reveals nothing about it
  static const std::string domain( "hive-pq-mldsa44-password-v1" );
  fc::sha256::encoder enc;
  enc.write( domain.data(), domain.size() );
  const std::string seed = account + role + password;
  enc.write( seed.data(), seed.size() );
  return enc.result();
}

const pq_signatures_extension* find_pq_signatures( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( is_pq_signatures_extension( e ) )
      return &e.get< pq_signatures_extension >();
  return nullptr;
}

bool has_pq_signatures( const transaction& trx )
{
  return find_pq_signatures( trx ) != nullptr;
}

size_t pq_signature_count( const transaction& trx )
{
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  return ext ? ext->signatures.size() : 0;
}

transaction strip_pq_signatures( const transaction& trx )
{
  transaction result( trx );
  result.extensions = extensions_without_pq_signatures( trx.extensions );
  return result;
}

const pq_key_registration_extension* find_pq_key_registrations( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( is_pq_key_registration_extension( e ) )
      return &e.get< pq_key_registration_extension >();
  return nullptr;
}

bool pq_signatures_need_registry( const transaction& trx )
{
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  if( ext == nullptr )
    return false;
  const auto in_trx = registered_in( trx );
  for( const pq_signature& s : ext->signatures )
    if( in_trx.find( mldsa44_sig( s ).key ) == in_trx.end() )
      return true;
  return false;
}

size_t pq_witness_size( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( is_pq_signatures_extension( e ) )
      return fc::raw::pack_size( e );
  return 0;
}

size_t pq_weight( size_t packed_size, size_t witness_size )
{
  FC_ASSERT( witness_size <= packed_size );
  return packed_size - witness_size + ( witness_size + HIVE_PQ_WITNESS_SCALE_FACTOR - 1 ) / HIVE_PQ_WITNESS_SCALE_FACTOR;
}

void validate_pq_signatures( const transaction& trx )
{
  if( const pq_signatures_extension* ext = find_pq_signatures( trx ) )
  {
    FC_ASSERT( !ext->signatures.empty(), "Post-quantum signatures extension must not be empty" );
    FC_ASSERT( ext->signatures.size() <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION,
               "Too many post-quantum signatures in one transaction",
               ("count", ext->signatures.size())("max", HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION) );
    for( const pq_signature& s : ext->signatures )
      FC_ASSERT( (uint8_t)mldsa44_sig( s ).key.key_data.data[0] == HIVE_PQ_KEY_TAG_MLDSA44,
                 "Post-quantum signature names a key that is not an ML-DSA-44 key commitment" );
  }

  // a registration may outlive its signatures (pruned block), so it is checked on its own here; that every
  // registered key also signs is checked with the signatures (add_pq_signature_keys)
  if( const pq_key_registration_extension* reg = find_pq_key_registrations( trx ) )
  {
    FC_ASSERT( !reg->keys.empty(), "Post-quantum key registration extension must not be empty" );
    FC_ASSERT( reg->keys.size() <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION,
               "Too many post-quantum key registrations in one transaction",
               ("count", reg->keys.size())("max", HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION) );
    flat_set< public_key_type > seen;
    for( const pq_public_key& k : reg->keys )
      FC_ASSERT( seen.insert( pq_key_commitment( k ) ).second, "Duplicate post-quantum key registration" );
  }
}

bool add_pq_signature_keys( const transaction& trx, const digest_type& sig_digest, flat_set< public_key_type >& keys,
                            const pq_key_lookup* registry )
{
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  const auto in_trx = registered_in( trx );

  if( registry == nullptr && !in_trx.empty() )
  {
    // a registration proves possession: every key a transaction registers must sign it
    flat_set< public_key_type > signing;
    if( ext != nullptr )
      for( const pq_signature& s : ext->signatures )
        signing.insert( mldsa44_sig( s ).key );
    for( const auto& r : in_trx )
      FC_ASSERT( signing.count( r.first ), "Registered post-quantum key does not sign the transaction",
                 ("key", r.first) );
  }

  if( ext == nullptr )
    return true;

  bool complete = true;
  for( const pq_signature& s : ext->signatures )
  {
    const mldsa44_signature& sig = mldsa44_sig( s );
    const auto own = in_trx.find( sig.key );
    std::optional< fc::pq::mldsa44::public_key_data > looked_up;
    const fc::pq::mldsa44::public_key_data* key = nullptr;

    if( registry == nullptr )
    {
      if( own == in_trx.end() )
      {
        complete = false; // needs the registry, checked on the main thread
        continue;
      }
      key = own->second;
    }
    else
    {
      if( own != in_trx.end() )
        continue; // already checked without the registry
      looked_up = ( *registry )( sig.key );
      FC_ASSERT( looked_up.has_value(), "Unknown post-quantum key: register it by including it in the transaction",
                 ("key", sig.key) );
      key = &*looked_up;
    }

    FC_ASSERT( fc::pq::mldsa44::verify( *key, sig_digest.data(), sig_digest.data_size(), sig.signature,
                                        signature_context() ),
               "Invalid post-quantum signature", ("key", sig.key) );
    HIVE_ASSERT( keys.insert( sig.key ).second, tx_duplicate_sig, "Duplicate signature detected" );
  }
  return complete;
}

void register_pq_key( signed_transaction& trx, const pq_private_key_type& key )
{
  pq_key_registration_extension ext;
  if( const pq_key_registration_extension* existing = find_pq_key_registrations( trx ) )
    ext = *existing;
  ext.keys.emplace_back( mldsa44_public_key{ fc::pq::mldsa44::public_key_from_seed( key ) } );

  transaction_extensions_type extensions;
  for( const auto& e : trx.extensions )
    if( !is_pq_key_registration_extension( e ) )
      extensions.insert( e );
  extensions.insert( transaction_extension( std::move( ext ) ) );
  trx.extensions = std::move( extensions );
}

void sign_pq( signed_transaction& trx, const pq_private_key_type& key, const chain_id_type& chain_id, pack_type pack )
{
  const digest_type d = trx.sig_digest( chain_id, pack );

  mldsa44_signature sig;
  sig.key = pq_key_commitment( key );
  sig.signature = fc::pq::mldsa44::sign( key, d.data(), d.data_size(), signature_context() );

  pq_signatures_extension ext;
  if( const pq_signatures_extension* existing = find_pq_signatures( trx ) )
    ext = *existing;
  ext.signatures.emplace_back( std::move( sig ) );

  // flat_set elements are immutable (and ordered by variant tag only): replace the entry
  trx.extensions = extensions_without_pq_signatures( trx.extensions );
  trx.extensions.insert( transaction_extension( std::move( ext ) ) );
}

bool block_has_pq_signatures( const signed_block& block )
{
  for( const signed_transaction& trx : block.transactions )
    if( has_pq_signatures( trx ) )
      return true;
  return false;
}

signed_block strip_pq_signatures( const signed_block& block )
{
  signed_block result( block );
  for( signed_transaction& trx : result.transactions )
    if( has_pq_signatures( trx ) )
      trx.extensions = extensions_without_pq_signatures( trx.extensions );
  return result;
}

} } // hive::protocol
