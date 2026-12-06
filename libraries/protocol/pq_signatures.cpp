#include <hive/protocol/pq_signatures.hpp>
#include <hive/protocol/transaction.hpp>
#include <hive/protocol/block.hpp>
#include <hive/protocol/exceptions.hpp>

#include <fc/io/raw.hpp>
#include <fc/crypto/hex.hpp>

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

  template< typename Extension >
  bool is( const transaction_extension& e )
  {
    return e.which() == transaction_extension::tag< Extension >::value;
  }

  template< typename Extension >
  const Extension* find( const transaction& trx )
  {
    for( const auto& e : trx.extensions )
      if( is< Extension >( e ) )
        return &e.get< Extension >();
    return nullptr;
  }

  bool is_signing_key( const pq_public_key& key )
  {
    return key.which() == pq_public_key::tag< mldsa44_public_key >::value;
  }

  const fc::pq::mldsa44::public_key_data& mldsa44_key( const pq_public_key& key )
  {
    FC_ASSERT( is_signing_key( key ), "Not a post-quantum signing key" );
    return key.get< mldsa44_public_key >().key;
  }

  /// commitment -> public key for the signing keys trx registers itself
  flat_map< public_key_type, const fc::pq::mldsa44::public_key_data* > registered_in( const transaction& trx )
  {
    flat_map< public_key_type, const fc::pq::mldsa44::public_key_data* > result;
    if( const pq_key_registration_extension* reg = find_pq_key_registrations( trx ) )
      for( const pq_public_key& k : reg->keys )
        if( is_signing_key( k ) )
          result[ pq_key_commitment( k ) ] = &mldsa44_key( k );
    return result;
  }

  /// tag || sha256( tag || key ) in a public_key_type
  public_key_type commitment( uint8_t tag_byte, const char* key, size_t key_size )
  {
    const char tag = (char)tag_byte;
    fc::sha256::encoder enc;
    enc.write( &tag, 1 );
    enc.write( key, key_size );
    const fc::sha256 h = enc.result();

    fc::ecc::public_key_data data;
    static_assert( sizeof( data.data ) == 1 + sizeof( h._hash ), "a key commitment is a tag byte and a sha256" );
    data.data[0] = tag;
    memcpy( data.data + 1, h.data(), h.data_size() );
    return public_key_type( data );
  }

  fc::sha256 derive_seed( const std::string& domain, const char* secret, size_t secret_size )
  {
    fc::sha256::encoder enc;
    enc.write( domain.data(), domain.size() );
    enc.write( secret, secret_size );
    return enc.result();
  }

  const mldsa44_signature& mldsa44_sig( const pq_signature& s )
  {
    FC_ASSERT( s.which() == pq_signature::tag< mldsa44_signature >::value, "Unknown post-quantum signature scheme" );
    return s.get< mldsa44_signature >();
  }

  /// packed size of one signature of the scheme a commitment names
  size_t packed_signature_size( const public_key_type& key )
  {
    FC_ASSERT( (uint8_t)key.key_data.data[0] == HIVE_PQ_KEY_TAG_MLDSA44,
               "Post-quantum signer is not a known post-quantum key commitment", ("key", key) );
    static const size_t size = fc::raw::pack_size( pq_signature( mldsa44_signature() ) );
    return size;
  }

  template< typename Predicate >
  transaction_extensions_type extensions_without( const transaction_extensions_type& extensions, Predicate drop )
  {
    transaction_extensions_type result;
    for( const auto& e : extensions )
      if( !drop( e ) )
        result.insert( e );
    return result;
  }

  template< typename Extension >
  void replace_extension( transaction& trx, Extension&& ext )
  {
    // flat_set elements are immutable (and ordered by variant tag only): replace the entry
    trx.extensions = extensions_without( trx.extensions, []( const transaction_extension& e ) { return is< std::decay_t< Extension > >( e ); } );
    trx.extensions.insert( transaction_extension( std::forward< Extension >( ext ) ) );
  }
}

public_key_type pq_key_commitment( const fc::pq::mldsa44::public_key_data& key )
{
  return commitment( HIVE_PQ_KEY_TAG_MLDSA44, key.data, key.size() );
}

public_key_type pq_key_commitment( const pq_private_key_type& key )
{
  return pq_key_commitment( fc::pq::mldsa44::public_key_from_seed( key ) );
}

public_key_type pq_memo_key_commitment( const fc::pq::mlkem768::public_key_data& key )
{
  return commitment( HIVE_PQ_KEY_TAG_MLKEM768, key.data, key.size() );
}

public_key_type pq_memo_key_commitment( const pq_memo_private_key_type& key )
{
  return pq_memo_key_commitment( fc::pq::mlkem768::public_key_from_seed( key ) );
}

public_key_type pq_key_commitment( const pq_public_key& key )
{
  if( is_signing_key( key ) )
    return pq_key_commitment( key.get< mldsa44_public_key >().key );
  FC_ASSERT( key.which() == pq_public_key::tag< mlkem768_public_key >::value, "Unknown post-quantum key scheme" );
  return pq_memo_key_commitment( key.get< mlkem768_public_key >().key );
}

bool is_pq_key_commitment( const public_key_type& key )
{
  return (uint8_t)key.key_data.data[0] == HIVE_PQ_KEY_TAG_MLDSA44;
}

bool is_pq_memo_key_commitment( const public_key_type& key )
{
  return (uint8_t)key.key_data.data[0] == HIVE_PQ_KEY_TAG_MLKEM768;
}

bool is_any_pq_key_commitment( const public_key_type& key )
{
  return is_pq_key_commitment( key ) || is_pq_memo_key_commitment( key );
}

pq_private_key_type derive_pq_private_key( const fc::ecc::private_key& key )
{
  const fc::sha256 secret = key.get_secret();
  return derive_seed( "hive-pq-mldsa44-twin-v1", secret.data(), secret.data_size() );
}

pq_private_key_type derive_pq_private_key( const std::string& account, const std::string& role, const std::string& password )
{
  // the secp256k1 role key is sha256( account + role + password ); the post-quantum seed uses a separate domain so
  // that knowing the secp256k1 key (which a quantum attacker will) reveals nothing about it
  const std::string seed = account + role + password;
  return derive_seed( "hive-pq-mldsa44-password-v1", seed.data(), seed.size() );
}

pq_memo_private_key_type derive_pq_memo_private_key( const std::string& account, const std::string& password )
{
  const std::string seed = account + "memo" + password;
  return derive_seed( "hive-pq-mlkem768-password-v1", seed.data(), seed.size() );
}

pq_memo_private_key_type derive_pq_memo_private_key( const fc::ecc::private_key& key )
{
  const fc::sha256 secret = key.get_secret();
  return derive_seed( "hive-pq-mlkem768-twin-v1", secret.data(), secret.data_size() );
}

const pq_signatures_extension* find_pq_signatures( const transaction& trx )
{
  return find< pq_signatures_extension >( trx );
}

bool has_pq_signatures( const transaction& trx )
{
  return find_pq_signatures( trx ) != nullptr;
}

const pq_signers_extension* find_pq_signers( const transaction& trx )
{
  return find< pq_signers_extension >( trx );
}

size_t pq_signature_count( const transaction& trx )
{
  const pq_signers_extension* signers = find_pq_signers( trx );
  return signers ? signers->keys.size() : 0;
}

const pq_key_registration_extension* find_pq_key_registrations( const transaction& trx )
{
  return find< pq_key_registration_extension >( trx );
}

size_t pq_key_registration_count( const transaction& trx )
{
  const pq_key_registration_extension* reg = find_pq_key_registrations( trx );
  return reg ? reg->keys.size() : 0;
}

bool has_pq_extensions( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( e.which() != transaction_extension::tag< void_t >::value )
      return true;
  return false;
}

bool has_pq_signing_data( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( is< pq_signatures_extension >( e ) || is< pq_signers_extension >( e ) )
      return true;
  return false;
}

bool pq_signatures_need_registry( const transaction& trx )
{
  const pq_signers_extension* signers = find_pq_signers( trx );
  if( signers == nullptr )
    return false;
  const auto in_trx = registered_in( trx );
  for( const public_key_type& key : signers->keys )
    if( in_trx.find( key ) == in_trx.end() )
      return true;
  return false;
}

transaction strip_pq_signatures( const transaction& trx )
{
  transaction result( trx );
  result.extensions = extensions_without( trx.extensions, is< pq_signatures_extension > );
  return result;
}

transaction strip_pq_signing_data( const transaction& trx )
{
  transaction result( trx );
  result.extensions = extensions_without( trx.extensions,
    []( const transaction_extension& e ) { return is< pq_signatures_extension >( e ) || is< pq_signers_extension >( e ); } );
  return result;
}

size_t pq_witness_size( const transaction& trx )
{
  for( const auto& e : trx.extensions )
    if( is< pq_signatures_extension >( e ) )
      return fc::raw::pack_size( e );
  return 0;
}

size_t pq_declared_witness_size( const transaction& trx )
{
  const pq_signers_extension* signers = find_pq_signers( trx );
  if( signers == nullptr || signers->keys.empty() )
    return 0;
  // the extension's variant tag, the vector length, then one fixed-size signature per signer
  size_t size = fc::raw::pack_size( fc::unsigned_int( transaction_extension::tag< pq_signatures_extension >::value ) ) +
                fc::raw::pack_size( fc::unsigned_int( (uint32_t)signers->keys.size() ) );
  for( const public_key_type& key : signers->keys )
    size += packed_signature_size( key );
  return size;
}

size_t pq_weight( size_t packed_size, size_t present_witness_size, size_t declared_witness_size )
{
  FC_ASSERT( present_witness_size <= packed_size );
  return packed_size - present_witness_size +
         ( declared_witness_size + HIVE_PQ_WITNESS_SCALE_FACTOR - 1 ) / HIVE_PQ_WITNESS_SCALE_FACTOR;
}

void validate_pq_signatures( const transaction& trx )
{
  const pq_signers_extension* signers = find_pq_signers( trx );
  if( signers != nullptr )
  {
    FC_ASSERT( !signers->keys.empty(), "Post-quantum signers extension must not be empty" );
    FC_ASSERT( signers->keys.size() <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION,
               "Too many post-quantum signatures in one transaction",
               ("count", signers->keys.size())("max", HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION) );
    flat_set< public_key_type > seen;
    for( const public_key_type& key : signers->keys )
    {
      packed_signature_size( key ); // known scheme
      HIVE_ASSERT( seen.insert( key ).second, tx_duplicate_sig, "Duplicate signature detected", ("key", key) );
    }
  }

  // the signatures may be missing (pruned transaction), but when present there is one per signer, of its scheme
  if( const pq_signatures_extension* ext = find_pq_signatures( trx ) )
  {
    FC_ASSERT( signers != nullptr, "Post-quantum signatures without a post-quantum signers extension" );
    FC_ASSERT( ext->signatures.size() == signers->keys.size(),
               "Number of post-quantum signatures does not match the number of post-quantum signers",
               ("signatures", ext->signatures.size())("signers", signers->keys.size()) );
    for( const pq_signature& s : ext->signatures )
      mldsa44_sig( s ); // all known commitments name ML-DSA-44 keys so far
  }

  if( const pq_key_registration_extension* reg = find_pq_key_registrations( trx ) )
  {
    FC_ASSERT( !reg->keys.empty(), "Post-quantum key registration extension must not be empty" );
    FC_ASSERT( reg->keys.size() <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION,
               "Too many post-quantum key registrations in one transaction",
               ("count", reg->keys.size())("max", HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION) );
    flat_set< public_key_type > seen;
    for( const pq_public_key& k : reg->keys )
    {
      const public_key_type commitment = pq_key_commitment( k );
      FC_ASSERT( seen.insert( commitment ).second, "Duplicate post-quantum key registration" );
      if( !is_signing_key( k ) )
        continue; // a memo key cannot sign; its entry can only ever match its own commitment
      // a signing key registration proves possession: the key has to sign the transaction that registers it
      FC_ASSERT( signers != nullptr &&
                 std::find( signers->keys.begin(), signers->keys.end(), commitment ) != signers->keys.end(),
                 "Registered post-quantum key does not sign the transaction", ("key", commitment) );
    }
  }
}

bool add_pq_signature_keys( const transaction& trx, const digest_type& sig_digest, flat_set< public_key_type >& keys,
                            const pq_key_lookup* registry )
{
  const pq_signers_extension* signers = find_pq_signers( trx );
  if( signers == nullptr )
    return true;
  const pq_signatures_extension* ext = find_pq_signatures( trx );
  FC_ASSERT( ext != nullptr, "Post-quantum signatures are missing (pruned transaction): they cannot be checked" );
  FC_ASSERT( ext->signatures.size() == signers->keys.size(),
             "Number of post-quantum signatures does not match the number of post-quantum signers" );

  const auto in_trx = registered_in( trx );
  bool complete = true;
  for( size_t i = 0; i < signers->keys.size(); ++i )
  {
    const public_key_type& commitment = signers->keys[i];
    const mldsa44_signature& sig = mldsa44_sig( ext->signatures[i] );
    const auto own = in_trx.find( commitment );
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
      looked_up = ( *registry )( commitment );
      // authority failures, like a secp256k1 signature that recovers the wrong key: a transaction from JSON is then
      // tried again in the other serialization (legacy / HF26), whose digest its signers may have used
      HIVE_ASSERT( looked_up.has_value(), transaction_auth_exception,
                   "Unknown post-quantum key: register it by including it in the transaction", ("key", commitment) );
      key = &*looked_up;
    }

    HIVE_ASSERT( fc::pq::mldsa44::verify( *key, sig_digest.data(), sig_digest.data_size(), sig.signature,
                                          signature_context() ),
                 transaction_auth_exception, "Invalid post-quantum signature", ("key", commitment) );
    HIVE_ASSERT( keys.insert( commitment ).second, tx_duplicate_sig, "Duplicate signature detected" );
  }
  return complete;
}

void register_pq_key( signed_transaction& trx, const pq_private_key_type& key )
{
  pq_key_registration_extension ext;
  if( const pq_key_registration_extension* existing = find_pq_key_registrations( trx ) )
    ext = *existing;
  ext.keys.emplace_back( mldsa44_public_key{ fc::pq::mldsa44::public_key_from_seed( key ) } );
  replace_extension( trx, std::move( ext ) );
}

void register_pq_memo_key( signed_transaction& trx, const fc::pq::mlkem768::public_key_data& key )
{
  pq_key_registration_extension ext;
  if( const pq_key_registration_extension* existing = find_pq_key_registrations( trx ) )
    ext = *existing;
  ext.keys.emplace_back( mlkem768_public_key{ key } );
  replace_extension( trx, std::move( ext ) );
}

void sign_pq( signed_transaction& trx, const pq_private_key_type& key, const chain_id_type& chain_id, pack_type pack )
{
  // signer list and signatures are outside the signature digest: signers can sign in any order and independently
  const digest_type d = trx.sig_digest( chain_id, pack );

  pq_signers_extension signers;
  if( const pq_signers_extension* existing = find_pq_signers( trx ) )
    signers = *existing;
  pq_signatures_extension sigs;
  if( const pq_signatures_extension* existing = find_pq_signatures( trx ) )
    sigs = *existing;

  signers.keys.push_back( pq_key_commitment( key ) );
  sigs.signatures.emplace_back( mldsa44_signature{ fc::pq::mldsa44::sign( key, d.data(), d.data_size(), signature_context() ) } );

  replace_extension( trx, std::move( signers ) );
  replace_extension( trx, std::move( sigs ) );
}

pq_message_signature sign_pq_message( const digest_type& digest, const pq_private_key_type& key, bool include_public_key )
{
  static const std::string context( HIVE_PQ_MESSAGE_SIGNATURE_CONTEXT );
  const fc::pq::mldsa44::public_key_data pk = fc::pq::mldsa44::public_key_from_seed( key );
  pq_message_signature result;
  result.signer = pq_key_commitment( pk );
  if( include_public_key )
    result.key = pq_public_key( mldsa44_public_key{ pk } );
  result.signature = mldsa44_signature{ fc::pq::mldsa44::sign( key, digest.data(), digest.data_size(), context ) };
  return result;
}

public_key_type verify_pq_message( const digest_type& digest, const pq_message_signature& signature,
                                   const pq_key_lookup* registry )
{
  static const std::string context( HIVE_PQ_MESSAGE_SIGNATURE_CONTEXT );
  FC_ASSERT( is_pq_key_commitment( signature.signer ), "Message signer is not a post-quantum signing key commitment",
             ("signer", signature.signer) );
  std::optional< fc::pq::mldsa44::public_key_data > key;
  if( signature.key.has_value() )
  {
    FC_ASSERT( pq_key_commitment( *signature.key ) == signature.signer,
               "Public key in the message signature does not match its signer", ("signer", signature.signer) );
    key = mldsa44_key( *signature.key );
  }
  else
  {
    FC_ASSERT( registry != nullptr, "Message signature without public key and no key registry to look it up" );
    key = ( *registry )( signature.signer );
    FC_ASSERT( key.has_value(), "Unknown post-quantum key: the message signature has to include its public key",
               ("key", signature.signer) );
  }
  FC_ASSERT( fc::pq::mldsa44::verify( *key, digest.data(), digest.data_size(), mldsa44_sig( signature.signature ).signature,
                                      context ),
             "Invalid post-quantum message signature", ("signer", signature.signer) );
  return signature.signer;
}

std::string pq_message_signature_to_string( const pq_message_signature& signature )
{
  return fc::to_hex( fc::raw::pack_to_vector( signature ) );
}

pq_message_signature pq_message_signature_from_string( const std::string& text )
{
  FC_ASSERT( text.size() % 2 == 0 && text.size() <= 2 * 8192 &&
             text.find_first_not_of( "0123456789abcdefABCDEF" ) == std::string::npos, "Not a post-quantum message signature" );
  std::vector< char > data( text.size() / 2 );
  FC_ASSERT( fc::from_hex( text, data.data(), data.size() ) == data.size(), "Not a post-quantum message signature" );
  pq_message_signature result;
  fc::raw::unpack_from_vector( data, result );
  FC_ASSERT( fc::raw::pack_size( result ) == data.size(), "Trailing bytes after the post-quantum message signature" );
  return result;
}

pq_block_signature sign_pq_block( const digest_type& block_digest, const pq_private_key_type& key )
{
  static const std::string context( HIVE_PQ_BLOCK_SIGNATURE_CONTEXT );
  pq_block_signature result;
  result.key = pq_public_key( mldsa44_public_key{ fc::pq::mldsa44::public_key_from_seed( key ) } );
  result.signature = mldsa44_signature{ fc::pq::mldsa44::sign( key, block_digest.data(), block_digest.data_size(), context ) };
  return result;
}

public_key_type verify_pq_block_signature( const digest_type& block_digest, const pq_block_signature& signature )
{
  static const std::string context( HIVE_PQ_BLOCK_SIGNATURE_CONTEXT );
  const fc::pq::mldsa44::public_key_data& key = mldsa44_key( signature.key );
  FC_ASSERT( fc::pq::mldsa44::verify( key, block_digest.data(), block_digest.data_size(),
                                      mldsa44_sig( signature.signature ).signature, context ),
             "Invalid post-quantum block signature" );
  return pq_key_commitment( key );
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
      (transaction&)trx = strip_pq_signatures( trx );
  return result;
}

} } // hive::protocol

namespace fc
{
  void to_variant( const hive::protocol::pq_message_signature& sig, fc::variant& v )
  {
    v = hive::protocol::pq_message_signature_to_string( sig );
  }

  void from_variant( const fc::variant& v, hive::protocol::pq_message_signature& sig )
  {
    sig = hive::protocol::pq_message_signature_from_string( v.as_string() );
  }
}
