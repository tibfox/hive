#include <hive/protocol/hive_specialised_exceptions.hpp>
#include <hive/protocol/crypto_memo.hpp>

#include <fc/crypto/aes.hpp>
#include <fc/crypto/base58.hpp>

namespace hive { namespace protocol {

crypto_memo::memo_content crypto_memo::build_from_encrypted_content( const crypto_data::public_key_type& from, const crypto_data::public_key_type& to, crypto_data::content&& content )
{
  memo_content _result{ from, to, content.nonce, content.check, std::move( content.encrypted ) };

  return _result;
}

crypto_memo::memo_content crypto_memo::build_from_base58_content( const crypto_data::public_key_type& from, const crypto_data::public_key_type& to, const std::string& content )
{
  auto _c = from_string_impl<crypto_data::content>( content );
  HIVE_PROTOCOL_STRING_ASSERT( _c, "Build from `base58` content failed", ("subject", content) );
  return build_from_encrypted_content( from, to, std::move( _c.value() ) );
}

std::optional<crypto_memo::memo_content> crypto_memo::load_from_string( const std::string& data )
{
  HIVE_PROTOCOL_STRING_ASSERT( data.size() > 0, "Failed to load crypto memo from string: empty data", ("subject", data) );
  HIVE_PROTOCOL_STRING_ASSERT( data[0] == marker, "Failed to load crypto memo from string: `${data}`",
    ("subject", data)("first_char_in_data", std::string( 1, data[0] ))("marker", std::string( 1, marker ))
  );
  return from_string_impl<memo_content>( data.substr(1) );
}

std::optional<crypto_memo::memo_content> crypto_memo::load_from_string_buggy_format( const std::string& data )
{
  // Defensive check - protects against future refactoring that might call this directly
  if( data.empty() || data[0] != marker )
    return std::optional<memo_content>();

  auto buggy = from_string_impl<memo_content_buggy_format>( data.substr(1) );
  if( !buggy )
    return std::optional<memo_content>();
  // Convert buggy format to current format
  return memo_content{ buggy->from, buggy->to, buggy->nonce, buggy->check, std::move( buggy->encrypted ) };
}

std::string crypto_memo::dump_to_string( const memo_content& content )
{
  return marker + to_string_impl( content );
}

std::string crypto_memo::encrypt( const crypto_data::private_key_type& from, const crypto_data::public_key_type& to, const std::string& memo, std::optional<uint64_t> nonce /*= std::optional<uint64_t>()*/ )
{
  HIVE_PROTOCOL_STRING_ASSERT( memo.size() > 0, "Failed to encrypt memo: empty memo", ("subject", memo) );
  HIVE_PROTOCOL_STRING_ASSERT( memo[0] == marker, "Failed to encrypt memo: `${memo}`",
    ("subject", memo)("first_char_in_memo", std::string( 1, memo[0] ))("marker", std::string( 1, marker ))
  );
  return dump_to_string( build_from_encrypted_content( from.get_public_key(), to, encrypt_impl( from, to, memo.substr(1), nonce ) ) );
}

std::string crypto_memo::decrypt( key_finder_type key_finder, const std::string& encrypted_memo )
{
  try
  {
    // Try current format first (from, to, nonce, check, encrypted)
    auto _c = load_from_string( encrypted_memo );
    if( _c )
    {
      auto _result = decrypt_impl( key_finder, _c->from, _c->to, { _c->nonce, _c->check, std::move( _c->encrypted ) } );
      if( _result.has_value() )
        return _result.value();
      // Correct format parsed successfully but decryption failed (wrong key) - return original
      // Don't try buggy format as it would misinterpret correctly-formatted data
      return encrypted_memo;
    }

    // Current format parsing failed - try buggy format (nonce, check, encrypted, from, to)
    // This handles memos encrypted with the broken version from commit 3af2709be (versions 1.27.5-1.28.6)
    auto _c_buggy = load_from_string_buggy_format( encrypted_memo );
    if( _c_buggy )
    {
      auto _result = decrypt_impl( key_finder, _c_buggy->from, _c_buggy->to, { _c_buggy->nonce, _c_buggy->check, std::move( _c_buggy->encrypted ) } );
      if( _result.has_value() )
        return _result.value();
    }
  }
  catch( ... )
  {
    // If parsing or decryption fails for any reason, return original memo unchanged
  }

  return encrypted_memo;
}

namespace
{
  constexpr size_t pq_memo_header_size = fc::pq::mlkem768::ciphertext_size + sizeof( fc::sha256 );

  fc::sha512 pq_memo_shared_secret( const fc::sha256& ss, const char* ciphertext, const public_key_type& from, const public_key_type& to )
  {
    static const std::string domain( "hive-memo-mlkem768-v1" );
    fc::sha512::encoder enc;
    enc.write( domain.data(), domain.size() );
    enc.write( ss.data(), ss.data_size() );
    enc.write( ciphertext, fc::pq::mlkem768::ciphertext_size );
    enc.write( from.key_data.data, from.key_data.size() );
    enc.write( to.key_data.data, to.key_data.size() );
    return enc.result();
  }

  /// what the sender copy of the shared secret is masked with
  fc::sha256 pq_memo_sender_mask( const fc::sha256& sender_secret, uint64_t nonce, const char* ciphertext )
  {
    static const std::string domain( "hive-memo-mlkem768-sender-v1" );
    fc::sha256::encoder enc;
    enc.write( domain.data(), domain.size() );
    enc.write( sender_secret.data(), sender_secret.data_size() );
    fc::raw::pack( enc, nonce );
    enc.write( ciphertext, fc::pq::mlkem768::ciphertext_size );
    return enc.result();
  }

  /// as crypto_data does it for memos today
  fc::sha512 pq_memo_encryption_key( uint64_t nonce, const fc::sha512& shared_secret )
  {
    fc::sha512::encoder enc;
    fc::raw::pack( enc, nonce );
    fc::raw::pack( enc, shared_secret );
    return enc.result();
  }

  fc::sha256 xor_of( const fc::sha256& a, const fc::sha256& b )
  {
    fc::sha256 result;
    for( size_t i = 0; i < 4; ++i )
      result._hash[i] = a._hash[i] ^ b._hash[i];
    return result;
  }

  std::optional< crypto_memo::pq_memo_content > load_pq_memo( const std::string& memo )
  {
    if( memo.size() < 2 || memo[0] != '#' )
      return std::optional< crypto_memo::pq_memo_content >();
    try
    {
      const std::vector<char> data = fc::from_base58( memo.substr( 1 ) );
      crypto_memo::pq_memo_content content;
      fc::raw::unpack_from_vector( data, content );
      if( !is_pq_memo_key_commitment( content.to ) || content.encrypted.size() <= pq_memo_header_size )
        return std::optional< crypto_memo::pq_memo_content >();
      return content;
    }
    catch( ... ) {}
    return std::optional< crypto_memo::pq_memo_content >();
  }
}

bool crypto_memo::is_pq_memo( const std::string& memo )
{
  return load_pq_memo( memo ).has_value();
}

std::string crypto_memo::encrypt_pq( const hive::protocol::public_key_type& from, const fc::sha256& sender_secret,
                                     const fc::pq::mlkem768::public_key_data& to_key, const std::string& memo,
                                     const fc::sha256& randomness, std::optional<uint64_t> nonce )
{
  HIVE_PROTOCOL_STRING_ASSERT( memo.size() > 0 && memo[0] == marker, "Failed to encrypt memo: `${memo}`",
    ("subject", memo)("memo", memo)("marker", std::string( 1, marker )) );
  pq_memo_content content;
  content.from = from;
  content.to = pq_memo_key_commitment( to_key );
  content.nonce = nonce.value_or( fc::time_point::now().time_since_epoch().count() );

  const auto encapsulated = fc::pq::mlkem768::encapsulate( to_key, randomness );
  const char* ciphertext = encapsulated.first.data;
  const fc::sha512 key = pq_memo_encryption_key( content.nonce,
    pq_memo_shared_secret( encapsulated.second, ciphertext, content.from, content.to ) );
  content.check = fc::sha256::hash( key )._hash[0];

  const fc::sha256 sender_copy = xor_of( encapsulated.second, pq_memo_sender_mask( sender_secret, content.nonce, ciphertext ) );
  const std::vector<char> body = fc::aes_encrypt( key, fc::raw::pack_to_vector( memo.substr( 1 ) ) );
  content.encrypted.reserve( pq_memo_header_size + body.size() );
  content.encrypted.insert( content.encrypted.end(), ciphertext, ciphertext + fc::pq::mlkem768::ciphertext_size );
  content.encrypted.insert( content.encrypted.end(), sender_copy.data(), sender_copy.data() + sender_copy.data_size() );
  content.encrypted.insert( content.encrypted.end(), body.begin(), body.end() );
  return marker + fc::to_base58( fc::raw::pack_to_vector( content ) );
}

std::optional< std::string > crypto_memo::decrypt_pq( pq_secret_finder_type secret_finder, const std::string& encrypted_memo )
{
  const std::optional< pq_memo_content > content = load_pq_memo( encrypted_memo );
  if( !content )
    return std::optional< std::string >();
  try
  {
    const char* ciphertext = content->encrypted.data();
    fc::sha256 ss;
    if( const std::optional< fc::sha256 > recipient_seed = secret_finder( content->to ) )
    {
      fc::pq::mlkem768::ciphertext_data ct;
      memcpy( ct.data, ciphertext, ct.size() );
      ss = fc::pq::mlkem768::decapsulate( *recipient_seed, ct );
    }
    else if( const std::optional< fc::sha256 > sender_secret = secret_finder( content->from ) )
    {
      fc::sha256 sender_copy;
      memcpy( sender_copy.data(), ciphertext + fc::pq::mlkem768::ciphertext_size, sender_copy.data_size() );
      ss = xor_of( sender_copy, pq_memo_sender_mask( *sender_secret, content->nonce, ciphertext ) );
    }
    else
      return std::optional< std::string >();

    const fc::sha512 key = pq_memo_encryption_key( content->nonce, pq_memo_shared_secret( ss, ciphertext, content->from, content->to ) );
    if( (uint32_t)fc::sha256::hash( key )._hash[0] != content->check )
      return std::optional< std::string >();
    const std::vector<char> body( content->encrypted.begin() + pq_memo_header_size, content->encrypted.end() );
    const std::vector<char> plain = fc::aes_decrypt( key, body );
    std::string result;
    fc::raw::unpack_from_vector( plain, result );
    return result;
  }
  catch( ... ) {}
  return std::optional< std::string >();
}

fc::ecc::private_key pq_memo_companion_key( const pq_memo_private_key_type& key )
{
  static const std::string domain( "hive-pq-mlkem768-companion-v1" );
  fc::sha256::encoder enc;
  enc.write( domain.data(), domain.size() );
  enc.write( key.data(), key.data_size() );
  return fc::ecc::private_key::regenerate( enc.result() );
}

} } // hive::protocol
