#pragma once
#include <hive/chain/full_transaction.hpp>
#include <hive/chain/detail/block_attributes.hpp>

#include <hive/protocol/block.hpp>

#include <atomic>
#include <optional>
#include <mutex>

namespace hive { namespace chain {

using detail::block_attributes_t;
using detail::block_flags;
using hive::protocol::block_header;
using hive::protocol::block_id_type;
using hive::protocol::checksum_type;
using hive::protocol::digest_type;
using hive::protocol::public_key_type;
using hive::protocol::signed_block;
using hive::protocol::signed_block_header;
using hive::protocol::signature_type;

// stores a compressed block and the information about how it was compressed
// (the attributes are needed to correctly decompress it & to tell what peers
// can understand it)
struct compressed_block_data
{
  block_attributes_t compression_attributes;
  std::unique_ptr<char[]> compressed_bytes;
  size_t compressed_size;
};

// stores a serialized block
struct uncompressed_block_data
{
  std::unique_ptr<char[]> raw_bytes;
  size_t raw_size;
};


struct decoded_block_storage_type
{
  uncompressed_block_data uncompressed_block;
  std::optional<signed_block> block;

  decoded_block_storage_type();
  ~decoded_block_storage_type();
  static std::atomic<uint32_t> number_of_instances_created;
  static std::atomic<uint32_t> number_of_instances_destroyed;
};

class full_block_type
{
  private:
    // compressed version of the block
    // we can hold two versions of the compressed block -- the preferred version, which
    // we will store in the block log and share with capable peers; and an alternate
    // version which is compresed without a dictionary, that's capable of being shared
    // with peers that don't have the same compression dictionaries as we do
    mutable std::atomic<bool> has_compressed_block = { false };
    mutable std::atomic<bool> has_alternate_compressed_block = { false };
    mutable std::mutex compressed_block_mutex;
    mutable compressed_block_data compressed_block;
    mutable compressed_block_data alternate_compressed_block;
    mutable fc::microseconds compression_time;
    mutable fc::microseconds alternate_compression_time;

    // uncompressed version of the block
    mutable std::atomic<bool> has_uncompressed_block = { false };
    mutable std::mutex uncompressed_block_mutex;
    mutable std::shared_ptr<decoded_block_storage_type> decoded_block_storage;
    mutable fc::microseconds uncompression_time;

    mutable std::atomic<bool> has_unpacked_block_header = { false };
    mutable std::mutex unpacked_block_header_mutex;
    mutable size_t block_header_size; // only valid when has_unpacked_block_header
    mutable size_t signed_block_header_size; // only valid when has_unpacked_block_header
    mutable digest_type digest; // only valid when has_unpacked_block_header
    mutable fc::microseconds decode_block_header_time; // only valid when has_unpacked_block_header

    mutable std::atomic<bool> has_block_id = { false };
    mutable block_id_type block_id; // only valid when has_block_id


    mutable std::atomic<bool> has_legacy_block_message_hash = { false };
    mutable std::mutex legacy_block_message_hash_mutex;
    mutable fc::ripemd160 legacy_block_message_hash; // only valid when has_legacy_block_message_hash
    mutable fc::microseconds compute_legacy_block_message_hash_time; // only valid when has_legacy_block_message_hash


    mutable std::atomic<bool> has_unpacked_block = { false };
    mutable std::mutex unpacked_block_mutex;
    mutable std::vector<std::shared_ptr<full_transaction_type>> full_transactions; // only valid when has_unpacked_block
    mutable fc::microseconds decode_block_time; // only valid when has_unpacked_block

    mutable std::mutex block_signing_key_merkle_root_mutex;
    mutable std::optional<public_key_type> block_signing_key;
    mutable bool block_signing_key_accessed = false;
    mutable std::optional<checksum_type> merkle_root;
    mutable bool merkle_key_accessed = false;
    mutable fc::microseconds compute_merkle_root_time;
    mutable fc::microseconds compute_block_signing_key_time;

    static std::atomic<uint32_t> number_of_instances_created;
    static std::atomic<uint32_t> number_of_instances_destroyed;

    fc::ecc::public_key signee(const signature_type& witness_signature, const digest_type& digest) const;

  public:
    static block_id_type construct_block_id(const char* signed_block_header_begin, size_t signed_block_header_size, uint32_t block_num);
    /// block id and digest of a header that carries a pq_block_signature (both leave that extension out)
    static void compute_id_and_digest_without_pq_block_signature(const signed_block_header& header, block_id_type* id, digest_type* digest);

    /// Compute block_id from compressed block data without constructing a full_block_type.
    /// Decompresses the block, parses the signed_block_header boundary, and computes SHA224.
    static block_id_type compute_block_id_from_compressed_data(const char* compressed_data, size_t compressed_size,
                                                               const block_attributes_t& attributes);

    full_block_type();
    ~full_block_type();

    static std::shared_ptr<full_block_type> create_from_compressed_block_data(std::unique_ptr<char[]>&& compressed_bytes, 
                                                                              size_t compressed_size,
                                                                              const block_attributes_t& compression_attributes,
                                                                              const std::optional<block_id_type> block_id = std::optional<block_id_type>());
    static std::shared_ptr<full_block_type> create_from_uncompressed_block_data(std::unique_ptr<char[]>&& raw_bytes, size_t raw_size,
                                                                                const std::optional<block_id_type> block_id = std::optional<block_id_type>());
    static std::shared_ptr<full_block_type> create_from_signed_block(const signed_block& block);

    /// signer: secp256k1 producer key; pq_signer: post-quantum producer key instead (pq_block_signer/pq_block_signature)
    static std::shared_ptr<full_block_type> create_from_block_header_and_transactions(const block_header& header, 
                                                                                      const std::vector<std::shared_ptr<full_transaction_type>>& full_transactions,
                                                                                      const fc::ecc::private_key* signer,
                                                                                      const hive::protocol::pq_private_key_type* pq_signer = nullptr);

    /// what pruning drops from a block: the producer's post-quantum signature and those of its transactions
    struct pq_block_witness
    {
      std::optional<hive::protocol::pq_block_signature> block_signature;
      std::vector<std::pair<uint32_t, hive::protocol::pq_signatures_extension>> transaction_signatures; ///< by transaction index
      bool empty() const { return !block_signature && transaction_signatures.empty(); }
    };

    /// This block with all post-quantum signatures dropped, as a node that prunes them stores it: same id, digest and
    /// transaction merkle root; the pq_witness_root extension stays but can no longer be checked.
    std::shared_ptr<full_block_type> create_with_pq_signatures_stripped() const;
    /// the post-quantum signatures of this block (what create_with_pq_signatures_stripped() drops)
    pq_block_witness get_pq_signatures() const;
    /// a pruned copy of a block with the given post-quantum signatures put back (same id); throws if the result does
    /// not match the block's pq_witness_root or its pq_block_signer
    std::shared_ptr<full_block_type> create_with_pq_signatures_restored(const pq_block_witness& signatures) const;

    void decode_block() const; // immediately decompresses & unpacks the block, called by the worker thread
    const signed_block& get_block() const;
    void decode_block_header() const;
    void decode_block_id_only() const; // like decode_block_header but skips SHA256 digest computation
    const signed_block_header& get_block_header() const;
    const block_id_type& get_block_id() const;
    uint32_t get_block_num() const;
    bool has_decoded_block_id() const;

    void compute_legacy_block_message_hash() const;
    const fc::ripemd160& get_legacy_block_message_hash() const;
    void compute_signing_key() const;
    /// the key the block is signed with: recovered from the secp256k1 witness_signature, or the pq_block_signer key once
    /// its pq_block_signature is verified. Throws if no key can be recovered or the signature is invalid or missing.
    const public_key_type& get_signing_key() const;
    /// the producer's key for display (APIs, tools): the pq_block_signer key without checking its signature (which a
    /// pruned block no longer has), otherwise get_signing_key()
    public_key_type get_producer_key() const;
    /// the digest the producer signs (sha256 of the header without its pq_block_signature)
    const digest_type& get_digest() const;

    void decompress_block() const;
    const uncompressed_block_data& get_uncompressed_block() const;
    uint32_t get_uncompressed_block_size() const;
    /// size counted toward maximum_block_size: post-quantum signature bytes count 1/HIVE_PQ_WITNESS_SCALE_FACTOR
    uint32_t get_block_weight() const;

    bool has_compressed_block_data() const;
    std::optional<uint8_t> get_best_available_zstd_compression_dictionary_number() const;
    void compress_block() const; // immediately compresses the block, called by the worker thread
    const compressed_block_data& get_compressed_block() const; // returns the compressed block (if not already compressed, this compresses the block first)
    void alternate_compress_block() const;
    const compressed_block_data& get_alternate_compressed_block() const;

    const std::vector<std::shared_ptr<full_transaction_type>>& get_full_transactions() const;
    static checksum_type compute_merkle_root(const std::vector<std::shared_ptr<full_transaction_type>>& full_transactions);
    /// merkle root over the full transactions (post-quantum signatures included); empty if none carries any
    static std::optional<checksum_type> compute_pq_witness_root(const std::vector<std::shared_ptr<full_transaction_type>>& full_transactions);
    void compute_merkle_root() const;
    const checksum_type& get_merkle_root() const;
};

} } // end namespace hive::chain
