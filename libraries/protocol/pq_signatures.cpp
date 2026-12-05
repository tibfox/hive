#include <hive/protocol/pq_signatures.hpp>
#include <hive/protocol/transaction.hpp>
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

void validate_pq_signatures( const transaction& trx )
{
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  if( ext == nullptr )
    return;
  FC_ASSERT( !ext->signatures.empty(), "Post-quantum signatures extension must not be empty" );
  FC_ASSERT( ext->signatures.size() <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION,
             "Too many post-quantum signatures in one transaction",
             ("count", ext->signatures.size())("max", HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION) );
}

void add_pq_signature_keys( const transaction& trx, const digest_type& sig_digest, flat_set< public_key_type >& keys )
{
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  if( ext == nullptr )
    return;

  for( const pq_signature& s : ext->signatures )
  {
    FC_ASSERT( s.which() == pq_signature::tag< mldsa44_signature >::value, "Unknown post-quantum signature scheme" );
    const mldsa44_signature& sig = s.get< mldsa44_signature >();
    FC_ASSERT( fc::pq::mldsa44::verify( sig.public_key, sig_digest.data(), sig_digest.data_size(), sig.signature,
                                        signature_context() ),
               "Invalid post-quantum signature", ("key", pq_key_commitment( sig.public_key )) );
    HIVE_ASSERT( keys.insert( pq_key_commitment( sig.public_key ) ).second, tx_duplicate_sig,
                 "Duplicate signature detected" );
  }
}

void sign_pq( signed_transaction& trx, const pq_private_key_type& key, const chain_id_type& chain_id, pack_type pack )
{
  const digest_type d = trx.sig_digest( chain_id, pack );

  mldsa44_signature sig;
  sig.public_key = fc::pq::mldsa44::public_key_from_seed( key );
  sig.signature = fc::pq::mldsa44::sign( key, d.data(), d.data_size(), signature_context() );

  pq_signatures_extension ext;
  if( const pq_signatures_extension* existing = find_pq_signatures( trx ) )
    ext = *existing;
  ext.signatures.emplace_back( std::move( sig ) );

  // flat_set elements are immutable (and ordered by variant tag only): replace the entry
  trx.extensions = extensions_without_pq_signatures( trx.extensions );
  trx.extensions.insert( transaction_extension( std::move( ext ) ) );
}

} } // hive::protocol
