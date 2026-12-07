#pragma once

#include <fc/crypto/crypto_data.hpp>
#include <hive/protocol/pq_signatures.hpp>

namespace hive { namespace protocol {

using crypto_data = fc::crypto_data;

class crypto_memo: public crypto_data
{
  public:

    struct memo_content
    {
      public_key_type   from;
      public_key_type   to;
      uint64_t          nonce = 0;
      uint32_t          check = 0;
      std::vector<char> encrypted;
    };

    /// Buggy format with incorrect field order (from commit 3af2709be, versions 1.27.5-1.28.6)
    /// Only used for decoding memos encrypted with the broken version - NOT a legacy standard
    struct memo_content_buggy_format
    {
      uint64_t          nonce = 0;
      uint32_t          check = 0;
      std::vector<char> encrypted;
      public_key_type   from;
      public_key_type   to;
    };

  private:

    const char marker = '#';

    std::optional<memo_content> load_from_string_buggy_format( const std::string& data );

  protected:

  public:

    ~crypto_memo() override = default;

    memo_content build_from_encrypted_content( const crypto_data::public_key_type& from, const crypto_data::public_key_type& to, crypto_data::content&& content );
    memo_content build_from_base58_content( const crypto_data::public_key_type& from, const crypto_data::public_key_type& to, const std::string& content );

    std::optional<memo_content> load_from_string( const std::string& data );
    std::string dump_to_string( const memo_content& content );

    /**
     * Encrypts given memo
     */
    std::string encrypt( const crypto_data::private_key_type& from, const crypto_data::public_key_type& to, const std::string& data, std::optional<uint64_t> nonce = std::optional<uint64_t>() );

    /**
     * Decrypts given memo (it has to start with #).
     */
    std::string decrypt( key_finder_type key_finder, const std::string& encrypted_data );

    /**
     * Post-quantum memos (to an account whose memo key is an ML-KEM-768 commitment, tag 0x20).
     *
     * Same text form and field layout as a memo today ("#" + base58 of from, to, nonce, check, encrypted), so old
     * parsers still read it, but `to` is the recipient's memo key commitment and `encrypted` is
     *
     *   ML-KEM ciphertext (1088 bytes) || sender copy (32 bytes) || AES-256-CBC ciphertext
     *
     * with ss the encapsulated secret, shared = sha512( "hive-memo-mlkem768-v1" || ss || ciphertext || from || to ),
     * the AES key and check derived from (nonce, shared) exactly like today's memos, and the sender copy
     * ss xor sha256( "hive-memo-mlkem768-sender-v1" || sender secret || nonce || ciphertext ), which lets the sender
     * (holder of the key named in `from`) read the memo too. `from` is the sender's memo key: a secp256k1 key (its
     * private key is the sender secret) or a memo key commitment (its seed is).
     */
    struct pq_memo_content
    {
      hive::protocol::public_key_type from;
      hive::protocol::public_key_type to;
      uint64_t                        nonce = 0;
      uint32_t                        check = 0;
      std::vector<char>               encrypted;
    };

    /// the 32-byte secret behind a memo key: a secp256k1 private key's secret or an ML-KEM-768 seed
    using pq_secret_finder_type = std::function< std::optional< fc::sha256 >( const hive::protocol::public_key_type& ) >;

    /// true if memo (starting with #) is a post-quantum memo
    static bool is_pq_memo( const std::string& memo );

    /**
     * Encrypts memo (starting with #) to the ML-KEM-768 public key to_key. from is the sender's memo key and
     * sender_secret the secret behind it; randomness (32 bytes) must be fresh for every memo.
     */
    std::string encrypt_pq( const hive::protocol::public_key_type& from, const fc::sha256& sender_secret,
                            const fc::pq::mlkem768::public_key_data& to_key, const std::string& memo,
                            const fc::sha256& randomness, std::optional<uint64_t> nonce = std::optional<uint64_t>() );

    /// Decrypts a post-quantum memo with the recipient's or the sender's secret; empty if neither is known or it fails.
    std::optional< std::string > decrypt_pq( pq_secret_finder_type secret_finder, const std::string& encrypted_memo );
};

/// secp256k1 key that a post-quantum memo key holder uses to write classic memos to accounts without one
fc::ecc::private_key pq_memo_companion_key( const hive::protocol::pq_memo_private_key_type& key );

} } // hive::protocol

FC_REFLECT( hive::protocol::crypto_memo::memo_content, (from)(to)(nonce)(check)(encrypted) )
FC_REFLECT( hive::protocol::crypto_memo::memo_content_buggy_format, (nonce)(check)(encrypted)(from)(to) )
FC_REFLECT( hive::protocol::crypto_memo::pq_memo_content, (from)(to)(nonce)(check)(encrypted) )
