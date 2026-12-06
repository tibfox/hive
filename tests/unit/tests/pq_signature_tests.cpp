#ifdef IS_TEST_NET

#include <boost/test/unit_test.hpp>

#include <hive/chain/detail/state/account_object.hpp>
#include <hive/chain/detail/state/account_object_multiindex.hpp>
#include <hive/chain/full_transaction.hpp>
#include <hive/chain/full_block.hpp>
#include <hive/chain/detail/state/pq_public_key_object_multiindex.hpp>
#include <hive/chain/database_exceptions.hpp>
#include <hive/chain/database_authority_getter.hpp>
#include <hive/chain/rc/resource_count.hpp>

#include <hive/protocol/pq_signatures.hpp>
#include <hive/protocol/crypto_memo.hpp>
#include <hive/protocol/transaction.hpp>

#include <fc/crypto/pq_dsa.hpp>

#include "../db_fixture/clean_database_fixture.hpp"
#include "../db_fixture/hived_fixture.hpp"

using namespace hive::chain;
using namespace hive::protocol;

/*
 * PROPOSAL / PROTOTYPE tests for post-quantum (ML-DSA-44) transaction signatures, see pq_signatures.hpp.
 */

namespace {

// runs f and requires that it throws an fc::exception whose details contain expected
template< typename F >
void require_failure( F&& f, const std::string& expected )
{
  try
  {
    f();
  }
  catch( const fc::exception& e )
  {
    const std::string details = e.to_detail_string();
    BOOST_REQUIRE_MESSAGE( details.find( expected ) != std::string::npos,
      "expected '" + expected + "' in: " + details.substr( 0, 1500 ) );
    return;
  }
  BOOST_FAIL( "expected a failure containing '" + expected + "'" );
}

// runs f and requires a block_body_mismatch_exception (a bad copy) whose details contain expected
template< typename F >
void require_bad_copy( F&& f, const std::string& expected )
{
  try
  {
    f();
  }
  catch( const hive::chain::block_body_mismatch_exception& e )
  {
    BOOST_REQUIRE_MESSAGE( e.to_detail_string().find( expected ) != std::string::npos, "expected '" + expected + "'" );
    return;
  }
  BOOST_FAIL( "expected a block_body_mismatch_exception containing '" + expected + "'" );
}

pq_private_key_type pq_key( const std::string& name )
{
  return fc::sha256::hash( "pq-test-key-" + name );
}

authority single_key_authority( const public_key_type& key )
{
  return authority( 1, key, 1 );
}

// trx with its post-quantum signatures extension replaced by ext (other extensions kept)
void replace_pq_signatures( signed_transaction& trx, const pq_signatures_extension& ext )
{
  transaction_extensions_type extensions = strip_pq_signatures( trx ).extensions;
  extensions.insert( transaction_extension( ext ) );
  trx.extensions = extensions;
}

// starts at HF28 so the tests can watch the behaviour change when HF29 activates
struct pq_fixture : public clean_database_fixture
{
  pq_fixture() : clean_database_fixture( shared_file_size_big, HIVE_HARDFORK_1_28 ) {}
  virtual ~pq_fixture() {}

  pack_type pack() const { return serialization_mode_controller::get_current_pack(); }

  signed_transaction make_transaction( const operation& op )
  {
    signed_transaction tx;
    tx.set_expiration( db->head_block_time() + HIVE_MAX_TIME_UNTIL_EXPIRATION );
    tx.operations.push_back( op );
    return tx;
  }

  custom_json_operation posting_op( const std::string& account, const std::string& payload = "{}" )
  {
    custom_json_operation op;
    op.required_posting_auths.insert( account );
    op.id = "pq_test";
    op.json = payload;
    return op;
  }

  transfer_operation active_op( const std::string& from, const std::string& to )
  {
    transfer_operation op;
    op.from = from;
    op.to = to;
    op.amount = ASSET( "0.001 TESTS" );
    return op;
  }

  bool is_registered( const pq_private_key_type& key ) const
  {
    return db->find_pq_public_key( pq_key_commitment( key ) ).has_value();
  }

  // op signed with the given post-quantum keys (registering the ones the chain does not know yet), no secp256k1 keys
  signed_transaction make_pq_signed( const operation& op, const std::vector< pq_private_key_type >& pq_keys )
  {
    signed_transaction tx = make_transaction( op );
    for( const auto& k : pq_keys )
      if( !is_registered( k ) )
        register_pq_key( tx, k );
    for( const auto& k : pq_keys )
      sign_pq( tx, k, db->get_chain_id(), pack() );
    return tx;
  }

  // pushes op signed with the given post-quantum keys first, then the given secp256k1 keys
  full_transaction_ptr push_signed( const operation& op, const std::vector< pq_private_key_type >& pq_keys,
                                    const std::vector< fc::ecc::private_key >& ecc_keys = {} )
  {
    return push_transaction( make_pq_signed( op, pq_keys ), ecc_keys );
  }

  void set_posting( const std::string& account, const authority& posting, const fc::ecc::private_key& active_key )
  {
    account_update2_operation op;
    op.account = account;
    op.posting = posting;
    push_transaction( op, active_key );
  }

  void set_active( const std::string& account, const authority& active, const fc::ecc::private_key& active_key )
  {
    account_update2_operation op;
    op.account = account;
    op.active = active;
    push_transaction( op, active_key );
  }

  authority posting_of( const std::string& account )
  {
    return db->get< account_authority_object, by_account >( account ).get_posting().to_authority();
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE( pq_signature_tests, pq_fixture )

BOOST_AUTO_TEST_CASE( mldsa44_primitives )
{
  try
  {
    BOOST_TEST_MESSAGE( "ML-DSA-44: deterministic keys, signatures that verify, and rejection of every tampering" );

    const auto seed = pq_key( "alice" );
    const auto pk = fc::pq::mldsa44::public_key_from_seed( seed );
    BOOST_REQUIRE( pk == fc::pq::mldsa44::public_key_from_seed( seed ) );
    BOOST_REQUIRE( !( pk == fc::pq::mldsa44::public_key_from_seed( pq_key( "bob" ) ) ) );

    const digest_type msg = fc::sha256::hash( "message" );
    const std::string ctx = HIVE_PQ_TRANSACTION_SIGNATURE_CONTEXT;
    auto sig = fc::pq::mldsa44::sign( seed, msg.data(), msg.data_size(), ctx );
    BOOST_REQUIRE( sig == fc::pq::mldsa44::sign( seed, msg.data(), msg.data_size(), ctx ) ); // deterministic
    BOOST_REQUIRE( fc::pq::mldsa44::verify( pk, msg.data(), msg.data_size(), sig, ctx ) );

    const digest_type other = fc::sha256::hash( "other message" );
    BOOST_REQUIRE( !fc::pq::mldsa44::verify( pk, other.data(), other.data_size(), sig, ctx ) );
    BOOST_REQUIRE( !fc::pq::mldsa44::verify( pk, msg.data(), msg.data_size(), sig, "another-context" ) );
    BOOST_REQUIRE( !fc::pq::mldsa44::verify( fc::pq::mldsa44::public_key_from_seed( pq_key( "bob" ) ),
                                             msg.data(), msg.data_size(), sig, ctx ) );
    auto bad_sig = sig;
    bad_sig.data[ 1000 ] ^= 1;
    BOOST_REQUIRE( !fc::pq::mldsa44::verify( pk, msg.data(), msg.data_size(), bad_sig, ctx ) );
    fc::pq::mldsa44::signature_data zero_sig;
    memset( zero_sig.data, 0, zero_sig.size() );
    BOOST_REQUIRE( !fc::pq::mldsa44::verify( pk, msg.data(), msg.data_size(), zero_sig, ctx ) );

    BOOST_TEST_MESSAGE( "Key commitments: tagged, distinct, never mistaken for secp256k1 keys, round-trip as STM strings" );
    const public_key_type commitment = pq_key_commitment( pk );
    BOOST_REQUIRE( commitment == pq_key_commitment( seed ) );
    BOOST_REQUIRE( is_pq_key_commitment( commitment ) );
    BOOST_REQUIRE( (uint8_t)commitment.key_data.data[0] == HIVE_PQ_KEY_TAG_MLDSA44 );
    BOOST_REQUIRE( commitment != pq_key_commitment( pq_key( "bob" ) ) );
    BOOST_REQUIRE( !is_pq_key_commitment( public_key_type( generate_private_key( "alice" ).get_public_key() ) ) );

    const std::string text = static_cast< std::string >( commitment );
    BOOST_TEST_MESSAGE( "  commitment as text: " + text );
    BOOST_REQUIRE( text.rfind( HIVE_ADDRESS_PREFIX, 0 ) == 0 );
    BOOST_REQUIRE( public_key_type( text ) == commitment );
    fc::variant v;
    fc::to_variant( commitment, v );
    public_key_type from_v;
    fc::from_variant( v, from_v );
    BOOST_REQUIRE( from_v == commitment );

    BOOST_TEST_MESSAGE( "Derived keys: twins of secp256k1 keys and password keys are deterministic and domain separated" );
    const auto ecc = generate_private_key( "alice" );
    BOOST_REQUIRE( derive_pq_private_key( ecc ) == derive_pq_private_key( ecc ) );
    BOOST_REQUIRE( derive_pq_private_key( ecc ) != ecc.get_secret() );
    BOOST_REQUIRE( derive_pq_private_key( "alice", "posting", "pw" ) == derive_pq_private_key( "alice", "posting", "pw" ) );
    BOOST_REQUIRE( derive_pq_private_key( "alice", "posting", "pw" ) != derive_pq_private_key( "alice", "active", "pw" ) );
    BOOST_REQUIRE( derive_pq_private_key( "alice", "posting", "pw" ) != fc::sha256::hash( std::string( "alicepostingpw" ) ) );
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( digests_exclude_pq_signatures )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();

    for( pack_type p : { pack_type::legacy, pack_type::hf26 } )
    {
      serialization_mode_controller::pack_guard guard( p );
      BOOST_TEST_MESSAGE( std::string( "Pack type: " ) + ( p == pack_type::legacy ? "legacy" : "hf26" ) );

      signed_transaction tx = make_transaction( active_op( "alice", HIVE_INIT_MINER_NAME ) );
      const digest_type unregistered_digest = tx.digest( p );
      // key registrations are signed data: they change the digest, unlike signatures
      register_pq_key( tx, pq_key( "alice" ) );
      register_pq_key( tx, pq_key( "bob" ) );
      BOOST_REQUIRE( tx.digest( p ) != unregistered_digest );
      const digest_type digest = tx.digest( p );
      const transaction_id_type id = tx.id( p );
      const digest_type sig_digest = tx.sig_digest( db->get_chain_id(), p );
      const digest_type merkle = tx.merkle_digest( p );
      const digest_type witness = tx.witness_digest( p );
      BOOST_REQUIRE( merkle == witness );
      const auto pending_merkle = tx.merkle_digest( p );

      sign_pq( tx, pq_key( "alice" ), db->get_chain_id(), p );
      sign_pq( tx, pq_key( "bob" ), db->get_chain_id(), p );
      BOOST_REQUIRE_EQUAL( pq_signature_count( tx ), 2u );

      BOOST_TEST_MESSAGE( "  digest, id and signature digest ignore signers and signatures; the merkle digest covers the "
                          "(permanent) signer list but not the (prunable) signatures; the witness digest covers both" );
      BOOST_REQUIRE( tx.digest( p ) == digest );
      BOOST_REQUIRE( tx.id( p ) == id );
      BOOST_REQUIRE( tx.sig_digest( db->get_chain_id(), p ) == sig_digest );
      BOOST_REQUIRE( tx.merkle_digest( p ) != pending_merkle );
      BOOST_REQUIRE( tx.merkle_digest( p ) == signed_transaction( strip_pq_signatures( tx ) ).witness_digest( p ) );
      BOOST_REQUIRE( tx.witness_digest( p ) != tx.merkle_digest( p ) );
      BOOST_REQUIRE( find_pq_signers( tx ) != nullptr && find_pq_signers( tx )->keys.size() == 2 );

      BOOST_TEST_MESSAGE( "  protocol and chain (raw byte) paths agree, and both recover the key commitments" );
      const auto ecc = generate_private_key( "alice" );
      auto full_tx = full_transaction_type::create_from_signed_transaction( tx, p, false );
      full_tx->sign_transaction( { ecc }, db->get_chain_id(), p );
      const signed_transaction& signed_tx = full_tx->get_transaction();
      BOOST_REQUIRE( full_tx->get_transaction_id() == id );
      BOOST_REQUIRE( signed_tx.sig_digest( db->get_chain_id(), p ) == sig_digest );

      const flat_set< public_key_type > expected{ public_key_type( ecc.get_public_key() ),
        pq_key_commitment( pq_key( "alice" ) ), pq_key_commitment( pq_key( "bob" ) ) };
      BOOST_REQUIRE( signed_tx.get_signature_keys( db->get_chain_id(), p ) == expected );

      // a fresh object parsed from the bytes takes the raw-buffer path in the chain
      auto parsed = full_transaction_type::create_from_signed_transaction( signed_tx, p, false );
      BOOST_REQUIRE( parsed->get_transaction_id() == id );
      BOOST_REQUIRE( parsed->get_merkle_digest() == signed_tx.merkle_digest( p ) );
      BOOST_REQUIRE( parsed->get_witness_digest() == signed_tx.witness_digest( p ) );
      BOOST_REQUIRE( parsed->get_merkle_digest() != parsed->get_witness_digest() );

      BOOST_TEST_MESSAGE( "  stripping the signatures at byte level gives the bytes of the stripped transaction" );
      signed_transaction stripped_tx = signed_tx;
      (transaction&)stripped_tx = strip_pq_signatures( signed_tx );
      const std::vector< char > stripped_bytes = parsed->get_serialized_transaction_without_pq_signatures();
      {
        serialization_mode_controller::pack_guard g( p );
        BOOST_REQUIRE( stripped_bytes == fc::raw::pack_to_vector( stripped_tx ) );
      }
      BOOST_REQUIRE( digest_type::hash( stripped_bytes.data(), stripped_bytes.size() ) == parsed->get_merkle_digest() );

      BOOST_TEST_MESSAGE( "  weight: signature bytes count a quarter" );
      const size_t size = parsed->get_transaction_size();
      const size_t w = parsed->get_pq_witness_size();
      BOOST_REQUIRE_EQUAL( size - w, stripped_bytes.size() );
      BOOST_REQUIRE_EQUAL( parsed->get_transaction_weight(), size - w + ( w + 3 ) / 4 );
    }
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( commitments_can_be_registered_before_the_hardfork )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    BOOST_REQUIRE( !db->has_hardfork( HIVE_HARDFORK_1_29_PQ_SIGNATURES ) );

    BOOST_TEST_MESSAGE( "Before the hardfork an account can already add its post-quantum key to an authority (hybrid)" );
    authority hybrid( 1, public_key_type( alice_post_key.get_public_key() ), 1, pq_key_commitment( pq_key( "alice" ) ), 1 );
    set_posting( "alice", hybrid, alice_private_key );
    generate_block();
    BOOST_REQUIRE( posting_of( "alice" ) == hybrid );

    BOOST_TEST_MESSAGE( "...but a transaction carrying post-quantum signatures is rejected until the hardfork" );
    require_failure( [&]{ push_signed( posting_op( "alice" ), { pq_key( "alice" ) } ); },
      "Post-quantum signatures are not allowed before hardfork" );
    // even when a secp256k1 signature alone would satisfy the authority
    require_failure( [&]{ push_signed( posting_op( "alice" ), { pq_key( "alice" ) }, { alice_post_key } ); },
      "Post-quantum signatures are not allowed before hardfork" );

    BOOST_TEST_MESSAGE( "The secp256k1 key in the hybrid authority keeps working" );
    push_signed( posting_op( "alice" ), {}, { alice_post_key } );
    generate_block();

    BOOST_TEST_MESSAGE( "After the hardfork the pre-registered key signs on its own" );
    inject_hardfork( HIVE_HARDFORK_1_29 );
    BOOST_REQUIRE( db->has_hardfork( HIVE_HARDFORK_1_29_PQ_SIGNATURES ) );
    push_signed( posting_op( "alice" ), { pq_key( "alice" ) } );
    generate_block();
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( pq_only_posting_authority )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice)(bob) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    vest( "bob", HIVE_asset( 100'000 ) );
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );

    BOOST_TEST_MESSAGE( "alice replaces her posting key with a post-quantum key, signed with her (secp256k1) active key" );
    const auto alice_pq = pq_key( "alice" );
    set_posting( "alice", single_key_authority( pq_key_commitment( alice_pq ) ), alice_private_key );
    generate_block();

    BOOST_TEST_MESSAGE( "A post-quantum signature alone satisfies the posting authority and the block applies" );
    auto tx = push_signed( posting_op( "alice", "{\"n\":1}" ), { alice_pq } );
    generate_block();
    BOOST_REQUIRE( db->is_known_transaction( tx->get_transaction_id() ) );

    BOOST_TEST_MESSAGE( "The old secp256k1 posting key no longer works" );
    require_failure( [&]{ push_signed( posting_op( "alice", "{\"n\":2}" ), {}, { alice_post_key } ); },
      "Missing Posting Authority" );

    BOOST_TEST_MESSAGE( "Someone else's post-quantum key does not satisfy alice's authority" );
    require_failure( [&]{ push_signed( posting_op( "alice", "{\"n\":3}" ), { pq_key( "mallory" ) } ); },
      "Missing Posting Authority" );

    BOOST_TEST_MESSAGE( "A signature over different content is rejected" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":4}" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      t.operations[0].get< custom_json_operation >().json = "{\"n\":5}";
      require_failure( [&]{ push_transaction( t ); }, "Invalid post-quantum signature" );
    }

    BOOST_TEST_MESSAGE( "A signature for another chain is rejected" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":6}" ) );
      sign_pq( t, alice_pq, fc::sha256::hash( "another chain" ), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Invalid post-quantum signature" );
    }

    BOOST_TEST_MESSAGE( "A corrupted signature is rejected" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":7}" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      pq_signatures_extension ext = *find_pq_signatures( t );
      ext.signatures[0].get< mldsa44_signature >().signature.data[ 7 ] ^= 0x40;
      replace_pq_signatures( t, ext );
      require_failure( [&]{ push_transaction( t ); }, "Invalid post-quantum signature" );
    }

    BOOST_TEST_MESSAGE( "bob (secp256k1 only) is unaffected" );
    push_signed( posting_op( "bob" ), {}, { bob_post_key } );
    generate_block();
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( hybrid_active_authority )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    fund( "alice", HIVE_asset( 10'000 ) );
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );

    BOOST_TEST_MESSAGE( "alice's active authority needs BOTH her secp256k1 and her post-quantum key (threshold 2)" );
    const auto alice_pq = pq_key( "alice" );
    authority both( 2, public_key_type( alice_private_key.get_public_key() ), 1, pq_key_commitment( alice_pq ), 1 );
    set_active( "alice", both, alice_private_key );
    generate_block();

    require_failure( [&]{ push_signed( active_op( "alice", HIVE_INIT_MINER_NAME ), {}, { alice_private_key } ); },
      "Missing Active Authority" );
    require_failure( [&]{ push_signed( active_op( "alice", HIVE_INIT_MINER_NAME ), { alice_pq } ); },
      "Missing Active Authority" );

    const asset before = db->get_account( "alice" ).get_hive_balance().to_asset();
    push_signed( active_op( "alice", HIVE_INIT_MINER_NAME ), { alice_pq }, { alice_private_key } );
    generate_block();
    BOOST_REQUIRE( db->get_account( "alice" ).get_hive_balance().to_asset() == before - ASSET( "0.001 TESTS" ) );
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( pq_signature_limits )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );
    const auto alice_pq = pq_key( "alice" );
    set_posting( "alice", single_key_authority( pq_key_commitment( alice_pq ) ), alice_private_key );
    generate_block();

    BOOST_TEST_MESSAGE( "The same post-quantum key twice is a duplicate signature" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      register_pq_key( t, alice_pq );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Duplicate signature" );
    }

    BOOST_TEST_MESSAGE( "An empty post-quantum signer list is invalid" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      t.extensions.insert( transaction_extension( pq_signers_extension() ) );
      require_failure( [&]{ push_transaction( t ); }, "must not be empty" );
    }

    BOOST_TEST_MESSAGE( "Signatures need a signer list, and exactly one signature per signer" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      signed_transaction no_signers = t;
      no_signers.extensions.clear();
      no_signers.extensions.insert( transaction_extension( *find_pq_signatures( t ) ) );
      require_failure( [&]{ push_transaction( no_signers ); }, "without a post-quantum signers extension" );
      sign_pq( t, pq_key( "bob" ), db->get_chain_id(), pack() );
      pq_signatures_extension one_missing = *find_pq_signatures( t );
      one_missing.signatures.pop_back();
      replace_pq_signatures( t, one_missing );
      require_failure( [&]{ push_transaction( t ); }, "does not match the number of post-quantum signers" );
    }

    BOOST_TEST_MESSAGE( "A transaction whose signatures were pruned cannot be pushed live" );
    {
      signed_transaction t = make_pq_signed( posting_op( "alice", "{\"pruned\":1}" ), { alice_pq } );
      (transaction&)t = strip_pq_signatures( t );
      require_failure( [&]{ push_transaction( t ); }, "Post-quantum signatures are missing" );
    }

    BOOST_TEST_MESSAGE( "More than the per-transaction maximum is invalid" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      for( size_t i = 0; i <= HIVE_PQ_MAX_SIGNATURES_PER_TRANSACTION; ++i )
        sign_pq( t, pq_key( "k" + std::to_string( i ) ), db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Too many post-quantum signatures" );
    }

    BOOST_TEST_MESSAGE( "An unneeded post-quantum signature is tolerated, like a redundant secp256k1 one since HF28" );
    push_signed( posting_op( "alice" ), { alice_pq, pq_key( "mallory" ) } );
    generate_block();
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}


BOOST_AUTO_TEST_CASE( key_registry )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice)(bob) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    vest( "bob", HIVE_asset( 100'000 ) );
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );
    const auto alice_pq = pq_key( "alice" );
    set_posting( "alice", single_key_authority( pq_key_commitment( alice_pq ) ), alice_private_key );
    generate_block();
    BOOST_REQUIRE( !is_registered( alice_pq ) );

    BOOST_TEST_MESSAGE( "A signature by an unknown key that the transaction does not register is rejected" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Unknown post-quantum key" );
    }

    BOOST_TEST_MESSAGE( "First use: the transaction carries the 1312-byte key, applying it stores the key in state" );
    auto first = push_signed( posting_op( "alice", "{\"n\":1}" ), { alice_pq } );
    generate_block();
    BOOST_REQUIRE( is_registered( alice_pq ) );
    {
      const auto& obj = db->get< pq_public_key_object, by_pq_commitment >( pq_key_commitment( alice_pq ) );
      BOOST_REQUIRE( obj.key.get< mldsa44_public_key >().key == fc::pq::mldsa44::public_key_from_seed( alice_pq ) );
      BOOST_REQUIRE_EQUAL( obj.registered_in_block, db->head_block_num() );
    }

    BOOST_TEST_MESSAGE( "Later uses name the key by its 33-byte commitment only" );
    auto later = push_signed( posting_op( "alice", "{\"n\":2}" ), { alice_pq } );
    BOOST_REQUIRE( find_pq_key_registrations( later->get_transaction() ) == nullptr );
    generate_block();
    BOOST_REQUIRE( db->is_known_transaction( later->get_transaction_id() ) );
    const size_t first_size = first->get_transaction_size();
    const size_t later_size = later->get_transaction_size();
    BOOST_TEST_MESSAGE( "  first use " + std::to_string( first_size ) + " bytes (weight " +
      std::to_string( first->get_transaction_weight() ) + "), later uses " + std::to_string( later_size ) +
      " bytes (weight " + std::to_string( later->get_transaction_weight() ) + ")" );
    BOOST_REQUIRE_EQUAL( first_size - later_size, fc::pq::mldsa44::public_key_size + 3 ); // key, two variant tags, vector length
    BOOST_REQUIRE( later->get_transaction_weight() < later_size / 2 );

    BOOST_TEST_MESSAGE( "A registered key must sign the transaction that registers it (proof of possession)" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":3}" ) );
      register_pq_key( t, pq_key( "mallory" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Registered post-quantum key does not sign" );
    }

    BOOST_TEST_MESSAGE( "The same key twice in one registration is invalid" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":4}" ) );
      register_pq_key( t, alice_pq );
      register_pq_key( t, alice_pq );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Duplicate post-quantum key registration" );
    }

    BOOST_TEST_MESSAGE( "Registering a key that is already known is harmless (two first uses racing)" );
    {
      signed_transaction t = make_transaction( posting_op( "alice", "{\"n\":5}" ) );
      register_pq_key( t, alice_pq );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      push_transaction( t );
      generate_block();
      const size_t registered_keys = db->get_index< pq_public_key_index, by_pq_commitment >().size();
      BOOST_REQUIRE_EQUAL( registered_keys, 1u );
    }

    BOOST_TEST_MESSAGE( "A key registered by one account is usable by any account that puts it in an authority" );
    set_posting( "bob", single_key_authority( pq_key_commitment( alice_pq ) ), bob_private_key );
    generate_block();
    auto bob_tx = push_signed( posting_op( "bob" ), { alice_pq } );
    BOOST_REQUIRE( find_pq_key_registrations( bob_tx->get_transaction() ) == nullptr );
    generate_block();

    BOOST_TEST_MESSAGE( "A popped block takes its registrations with it" );
    const auto carol_pq = pq_key( "carol" );
    set_posting( "bob", single_key_authority( pq_key_commitment( carol_pq ) ), bob_private_key );
    generate_block();
    push_signed( posting_op( "bob", "{\"n\":6}" ), { carol_pq } );
    generate_block();
    BOOST_REQUIRE( is_registered( carol_pq ) );
    db->pop_block();
    BOOST_REQUIRE( !is_registered( carol_pq ) );
    db->clear_pending();
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( rc_and_weight_survive_pruning )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );
    const auto alice_pq = pq_key( "alice" );

    BOOST_TEST_MESSAGE( "Weight and RC of a transaction and of its pruned copy are the same (replays must agree)" );
    signed_transaction tx = make_transaction( posting_op( "alice" ) );
    register_pq_key( tx, alice_pq );
    sign_pq( tx, alice_pq, db->get_chain_id(), pack() );
    signed_transaction pruned = tx;
    (transaction&)pruned = strip_pq_signatures( tx );

    auto full_tx = full_transaction_type::create_from_signed_transaction( tx, pack(), false );
    auto pruned_tx = full_transaction_type::create_from_signed_transaction( pruned, pack(), false );
    BOOST_REQUIRE_EQUAL( full_tx->get_transaction_weight(), pruned_tx->get_transaction_weight() );
    BOOST_REQUIRE( full_tx->get_transaction_size() > pruned_tx->get_transaction_size() );
    BOOST_REQUIRE_EQUAL( pq_declared_witness_size( tx ), full_tx->get_pq_witness_size() );
    BOOST_REQUIRE_EQUAL( pq_declared_witness_size( pruned ), full_tx->get_pq_witness_size() );
    BOOST_REQUIRE_EQUAL( pruned_tx->get_pq_witness_size(), 0u );

    const fc::time_point_sec now = db->head_block_time();
    count_resources_result full_usage, pruned_usage;
    count_resources( tx, full_tx->get_transaction_weight(), full_usage, now );
    count_resources( pruned, pruned_tx->get_transaction_weight(), pruned_usage, now );
    for( size_t i = 0; i < full_usage.size(); ++i )
      BOOST_REQUIRE_EQUAL( full_usage[i], pruned_usage[i] );

    BOOST_TEST_MESSAGE( "A registration pays for the state it takes, a post-quantum signer for its verification" );
    signed_transaction by_reference = make_transaction( posting_op( "alice" ) );
    sign_pq( by_reference, alice_pq, db->get_chain_id(), pack() );
    signed_transaction unsigned_tx = make_transaction( posting_op( "alice" ) );
    count_resources_result ref_usage, unsigned_usage;
    auto ref_tx = full_transaction_type::create_from_signed_transaction( by_reference, pack(), false );
    auto plain_tx = full_transaction_type::create_from_signed_transaction( unsigned_tx, pack(), false );
    count_resources( by_reference, ref_tx->get_transaction_weight(), ref_usage, now );
    count_resources( unsigned_tx, plain_tx->get_transaction_weight(), unsigned_usage, now );
    BOOST_REQUIRE( full_usage[ resource_state_bytes ] > ref_usage[ resource_state_bytes ] );
    BOOST_REQUIRE( ref_usage[ resource_execution_time ] > unsigned_usage[ resource_execution_time ] );
    // history bytes are charged on weight: a quarter of the 2.4 KB signature
    BOOST_REQUIRE( ref_usage[ resource_history_bytes ] < (int64_t)ref_tx->get_transaction_size() / 2 );
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( api_verification_uses_the_registry )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );
    const auto alice_pq = pq_key( "alice" );
    set_posting( "alice", single_key_authority( pq_key_commitment( alice_pq ) ), alice_private_key );
    generate_block();
    push_signed( posting_op( "alice", "{\"n\":1}" ), { alice_pq } ); // registers the key
    generate_block();

    signed_transaction tx = make_pq_signed( posting_op( "alice", "{\"n\":2}" ), { alice_pq } );
    BOOST_REQUIRE( find_pq_key_registrations( tx ) == nullptr );
    const auto getter = database_authority_getter( *db );
    const pq_key_lookup registry = [&]( const public_key_type& c ) { return db->find_pq_public_key( c ); };

    BOOST_TEST_MESSAGE( "Without the registry (old API behaviour) the signature by a registered key does not count" );
    require_failure( [&]{ tx.verify_authority( true, true, db->get_chain_id(), getter, pack(), HIVE_MAX_SIG_CHECK_DEPTH ); },
      "Missing Posting Authority" );

    BOOST_TEST_MESSAGE( "With the registry (database_api verify_authority, get_required_signatures) it does" );
    tx.verify_authority( true, true, db->get_chain_id(), getter, pack(), HIVE_MAX_SIG_CHECK_DEPTH,
                         HIVE_MAX_AUTHORITY_MEMBERSHIP, HIVE_MAX_SIG_CHECK_ACCOUNTS, &registry );
    BOOST_REQUIRE( tx.get_signature_keys( db->get_chain_id(), pack(), &registry ).count( pq_key_commitment( alice_pq ) ) );
    const auto required = tx.get_required_signatures( true, true, db->get_chain_id(), flat_set< public_key_type >(), getter,
      HIVE_MAX_SIG_CHECK_DEPTH, HIVE_MAX_AUTHORITY_MEMBERSHIP, HIVE_MAX_SIG_CHECK_ACCOUNTS, &registry );
    BOOST_REQUIRE( required.empty() ); // nothing more needed

    BOOST_TEST_MESSAGE( "The registry lookup behind find_pq_public_keys" );
    BOOST_REQUIRE( db->find_pq_public_key( pq_key_commitment( alice_pq ) ).has_value() );
    BOOST_REQUIRE( !db->find_pq_public_key( pq_key_commitment( pq_key( "nobody" ) ) ).has_value() );
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_SUITE_END()

/*
 * The other uses of keys: signed messages, encrypted memos, accounts that use post-quantum keys for everything.
 */
BOOST_FIXTURE_TEST_SUITE( pq_key_use_tests, pq_fixture )

BOOST_AUTO_TEST_CASE( message_signatures )
{
  try
  {
    const auto key = pq_key( "message" );
    const public_key_type commitment = pq_key_commitment( key );
    const digest_type digest = fc::sha256::hash( std::string( "log in to example.com, nonce 42" ) );

    BOOST_TEST_MESSAGE( "A message signature names its signer and, if asked, carries the public key" );
    const pq_message_signature with_key = sign_pq_message( digest, key, true );
    const pq_message_signature without_key = sign_pq_message( digest, key, false );
    BOOST_REQUIRE( with_key.signer == commitment && with_key.key.has_value() && !without_key.key.has_value() );
    BOOST_REQUIRE( verify_pq_message( digest, with_key ) == commitment );
    BOOST_TEST_MESSAGE( "  " + std::to_string( fc::raw::pack_size( with_key ) ) + " bytes with the key, " +
      std::to_string( fc::raw::pack_size( without_key ) ) + " without" );

    BOOST_TEST_MESSAGE( "Without the key a verifier looks it up (in the registry)" );
    require_failure( [&]{ verify_pq_message( digest, without_key ); }, "no key registry" );
    const pq_key_lookup knows_it = [&]( const public_key_type& c ) -> std::optional< fc::pq::mldsa44::public_key_data >
    {
      if( c == commitment )
        return fc::pq::mldsa44::public_key_from_seed( key );
      return std::optional< fc::pq::mldsa44::public_key_data >();
    };
    const pq_key_lookup knows_nothing = []( const public_key_type& ) { return std::optional< fc::pq::mldsa44::public_key_data >(); };
    BOOST_REQUIRE( verify_pq_message( digest, without_key, &knows_it ) == commitment );
    require_failure( [&]{ verify_pq_message( digest, without_key, &knows_nothing ); }, "Unknown post-quantum key" );

    BOOST_TEST_MESSAGE( "It proves nothing for another digest, another key, or a key swapped in" );
    require_failure( [&]{ verify_pq_message( fc::sha256::hash( std::string( "other" ) ), with_key ); },
                     "Invalid post-quantum message signature" );
    {
      pq_message_signature swapped = with_key;
      swapped.key = pq_public_key( mldsa44_public_key{ fc::pq::mldsa44::public_key_from_seed( pq_key( "mallory" ) ) } );
      require_failure( [&]{ verify_pq_message( digest, swapped ); }, "does not match its signer" );
      pq_message_signature renamed = sign_pq_message( digest, pq_key( "mallory" ), true );
      renamed.signer = commitment;
      require_failure( [&]{ verify_pq_message( digest, renamed ); }, "does not match its signer" );
    }

    BOOST_TEST_MESSAGE( "Domain separation: a transaction or block signature over the same 32 bytes is no message signature" );
    {
      signed_transaction tx = make_transaction( posting_op( "alice" ) );
      sign_pq( tx, key, db->get_chain_id(), pack() );
      const digest_type sig_digest = tx.sig_digest( db->get_chain_id(), pack() );
      pq_message_signature from_tx;
      from_tx.signer = commitment;
      from_tx.key = pq_public_key( mldsa44_public_key{ fc::pq::mldsa44::public_key_from_seed( key ) } );
      from_tx.signature = find_pq_signatures( tx )->signatures.at( 0 );
      require_failure( [&]{ verify_pq_message( sig_digest, from_tx ); }, "Invalid post-quantum message signature" );

      const pq_block_signature block_sig = sign_pq_block( digest, key );
      pq_message_signature from_block = with_key;
      from_block.signature = block_sig.signature;
      require_failure( [&]{ verify_pq_message( digest, from_block ); }, "Invalid post-quantum message signature" );
      // and the other way round
      pq_block_signature from_message{ block_sig.key, with_key.signature };
      require_failure( [&]{ verify_pq_block_signature( digest, from_message ); }, "Invalid post-quantum block signature" );
    }

    BOOST_TEST_MESSAGE( "Text form: hex of the binary form, round trip; garbage is refused" );
    const std::string text = pq_message_signature_to_string( with_key );
    BOOST_REQUIRE( pq_message_signature_from_string( text ).signer == commitment );
    BOOST_REQUIRE( verify_pq_message( digest, pq_message_signature_from_string( text ) ) == commitment );
    require_failure( [&]{ pq_message_signature_from_string( text + "00" ); }, "Trailing bytes" );
    require_failure( [&]{ pq_message_signature_from_string( "zz" ); }, "Not a post-quantum message signature" );
    BOOST_REQUIRE( fc::variant( with_key ).as_string() == text );

    BOOST_TEST_MESSAGE( "A memo key commitment cannot sign messages" );
    {
      pq_message_signature by_memo_key = with_key;
      by_memo_key.signer = pq_memo_key_commitment( pq_key( "memo" ) );
      require_failure( [&]{ verify_pq_message( digest, by_memo_key ); }, "not a post-quantum signing key commitment" );
    }
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( encrypted_memos )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice)(bob) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    fund( "bob", HIVE_asset( 1'000 ) );
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );

    const pq_memo_private_key_type alice_memo = derive_pq_memo_private_key( "alice", "alice's master password" );
    const fc::pq::mlkem768::public_key_data alice_memo_public = fc::pq::mlkem768::public_key_from_seed( alice_memo );
    const public_key_type alice_memo_commitment = pq_memo_key_commitment( alice_memo );
    BOOST_REQUIRE( is_pq_memo_key_commitment( alice_memo_commitment ) && !is_pq_key_commitment( alice_memo_commitment ) );
    BOOST_REQUIRE( (uint8_t)alice_memo_commitment.key_data.data[0] == HIVE_PQ_KEY_TAG_MLKEM768 );

    BOOST_TEST_MESSAGE( "The memo key goes on chain with the account_update that sets it, signed by the (secp256k1) active key" );
    {
      account_update_operation op;
      op.account = "alice";
      op.memo_key = alice_memo_commitment;
      signed_transaction tx = make_transaction( op );
      register_pq_memo_key( tx, alice_memo_public );
      push_transaction( tx, alice_private_key );
      generate_block();
    }
    BOOST_REQUIRE( db->get_account( "alice" ).memo_key == alice_memo_commitment );
    {
      const auto registered = db->find_any_pq_public_key( alice_memo_commitment );
      BOOST_REQUIRE( registered && registered->get< mlkem768_public_key >().key == alice_memo_public );
      BOOST_REQUIRE( !db->find_pq_public_key( alice_memo_commitment ) ); // not a signing key
    }

    BOOST_TEST_MESSAGE( "A memo key commitment cannot be used as a signer" );
    {
      signed_transaction tx = make_transaction( posting_op( "alice" ) );
      pq_signers_extension signers;
      signers.keys.push_back( alice_memo_commitment );
      tx.extensions.insert( transaction_extension( signers ) );
      require_failure( [&]{ push_transaction( tx, alice_post_key ); }, "not a known post-quantum key commitment" );
    }

    crypto_memo cm;
    const fc::ecc::private_key bob_memo = generate_private_key( "bob_memo" );
    const fc::sha256 bob_secret = bob_memo.get_secret();
    const public_key_type bob_memo_public( bob_memo.get_public_key() );
    const std::string text = "#Hi Alice, this memo stays private after secp256k1 is broken.";

    BOOST_TEST_MESSAGE( "bob (classic memo key) writes to alice (post-quantum memo key)" );
    const std::string memo = cm.encrypt_pq( bob_memo_public, bob_secret, alice_memo_public, text,
                                            fc::sha256::hash( std::string( "randomness" ) ), 1234 );
    BOOST_REQUIRE( crypto_memo::is_pq_memo( memo ) );
    BOOST_TEST_MESSAGE( "  " + std::to_string( text.size() - 1 ) + " characters become " + std::to_string( memo.size() ) +
                        " (limit " + std::to_string( HIVE_MAX_MEMO_SIZE ) + ")" );
    auto finder = [&]( std::map< public_key_type, fc::sha256 > keys )
    {
      return [keys]( const public_key_type& k ) -> std::optional< fc::sha256 >
      {
        auto it = keys.find( k );
        if( it == keys.end() )
          return std::optional< fc::sha256 >();
        return it->second;
      };
    };
    BOOST_REQUIRE( *cm.decrypt_pq( finder( { { alice_memo_commitment, alice_memo } } ), memo ) == text.substr( 1 ) );
    BOOST_TEST_MESSAGE( "...the sender can read it too, with the secret behind the key in `from`" );
    BOOST_REQUIRE( *cm.decrypt_pq( finder( { { bob_memo_public, bob_secret } } ), memo ) == text.substr( 1 ) );
    BOOST_TEST_MESSAGE( "...nobody else can, and a changed memo does not decrypt to the text (as today, the signed transfer, "
                        "not the memo, protects it against changes)" );
    BOOST_REQUIRE( !cm.decrypt_pq( finder( { { pq_memo_key_commitment( pq_key( "eve" ) ), pq_key( "eve" ) } } ), memo ) );
    BOOST_REQUIRE( !cm.decrypt_pq( finder( { { alice_memo_commitment, pq_key( "eve" ) } } ), memo ) );
    {
      std::vector< char > raw = fc::from_base58( memo.substr( 1 ) );
      raw[ raw.size() - 20 ] ^= 1;
      const auto changed = cm.decrypt_pq( finder( { { alice_memo_commitment, alice_memo } } ), "#" + fc::to_base58( raw ) );
      BOOST_REQUIRE( !changed || *changed != text.substr( 1 ) );
      raw = fc::from_base58( memo.substr( 1 ) );
      raw[ 33 + 33 + 8 + 4 + 2 + 100 ] ^= 1; // inside the ML-KEM ciphertext
      BOOST_REQUIRE( !cm.decrypt_pq( finder( { { alice_memo_commitment, alice_memo } } ), "#" + fc::to_base58( raw ) ) );
    }
    BOOST_TEST_MESSAGE( "...an old wallet sees the usual memo layout and gives the memo back unchanged instead of failing" );
    BOOST_REQUIRE( cm.decrypt( []( const fc::ecc::public_key& ) { return fc::optional< fc::ecc::private_key >(); }, memo ) == memo );

    BOOST_TEST_MESSAGE( "A sender with a post-quantum memo key writes to it the same way, and the transfer goes through" );
    {
      const std::string self = cm.encrypt_pq( alice_memo_commitment, alice_memo, alice_memo_public, "#note to self",
                                              fc::sha256::hash( std::string( "r2" ) ) );
      BOOST_REQUIRE( *cm.decrypt_pq( finder( { { alice_memo_commitment, alice_memo } } ), self ) == "note to self" );
      transfer_operation op = active_op( "bob", "alice" );
      op.memo = memo;
      push_transaction( op, bob_private_key );
      generate_block();
    }

    BOOST_TEST_MESSAGE( "To a classic memo key, a post-quantum memo key holder writes a classic memo with its companion key" );
    {
      const fc::ecc::private_key companion = pq_memo_companion_key( alice_memo );
      const std::string classic = cm.encrypt( companion, bob_memo_public, "#hello bob" );
      BOOST_REQUIRE( !crypto_memo::is_pq_memo( classic ) );
      const auto bob_finder = [&]( const fc::ecc::public_key& k ) -> fc::optional< fc::ecc::private_key >
      {
        if( public_key_type( k ) == bob_memo_public )
          return bob_memo;
        return fc::optional< fc::ecc::private_key >();
      };
      BOOST_REQUIRE( cm.decrypt( bob_finder, classic ) == "hello bob" );
    }

    BOOST_TEST_MESSAGE( "How much text fits under the memo size limit" );
    {
      size_t fits = 0;
      for( size_t n = 200; n < 400; ++n )
      {
        const std::string m = cm.encrypt_pq( bob_memo_public, bob_secret, alice_memo_public, "#" + std::string( n, 'x' ),
                                             fc::sha256::hash( std::string( "r3" ) ), 1 );
        if( m.size() >= HIVE_MAX_MEMO_SIZE )
          break;
        fits = n;
      }
      BOOST_TEST_MESSAGE( "  up to " + std::to_string( fits ) + " bytes of text" );
      BOOST_REQUIRE_GE( fits, 250u );
    }

    BOOST_TEST_MESSAGE( "Password derived memo keys are deterministic and differ from the signing keys" );
    BOOST_REQUIRE( derive_pq_memo_private_key( "alice", "alice's master password" ) == alice_memo );
    BOOST_REQUIRE( derive_pq_memo_private_key( "alice", "another password" ) != alice_memo );
    BOOST_REQUIRE( derive_pq_private_key( "alice", "memo", "alice's master password" ) != alice_memo );
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( pq_only_account_lifecycle )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    fund( "alice", HIVE_asset( 1'000'000 ) );
    vest( "alice", HIVE_asset( 100'000 ) );
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );

    const auto owner_key = pq_key( "carol-owner" );
    const auto active_key = pq_key( "carol-active" );
    const auto posting_key = pq_key( "carol-posting" );
    const pq_memo_private_key_type memo_key = derive_pq_memo_private_key( "carol", "pw" );

    BOOST_TEST_MESSAGE( "alice creates carol with post-quantum keys only (and registers carol's memo key)" );
    {
      account_create_operation op;
      op.fee = db->get_witness_schedule_object().median_props.account_creation_fee.to_asset();
      op.creator = "alice";
      op.new_account_name = "carol";
      op.owner = single_key_authority( pq_key_commitment( owner_key ) );
      op.active = single_key_authority( pq_key_commitment( active_key ) );
      op.posting = single_key_authority( pq_key_commitment( posting_key ) );
      op.memo_key = pq_memo_key_commitment( memo_key );
      signed_transaction tx = make_transaction( op );
      register_pq_memo_key( tx, fc::pq::mlkem768::public_key_from_seed( memo_key ) );
      push_transaction( tx, alice_private_key );
      generate_block();
    }
    vest( "carol", HIVE_asset( 500'000 ) ); // five post-quantum keys to register, persistent state RC each
    fund( "carol", HIVE_asset( 10'000 ) );
    generate_block();

    BOOST_TEST_MESSAGE( "carol transfers (active key, registered on first use) and posts (posting key)" );
    push_signed( active_op( "carol", "alice" ), { active_key } );
    push_signed( posting_op( "carol" ), { posting_key } );
    generate_block();
    BOOST_REQUIRE( is_registered( active_key ) && is_registered( posting_key ) );

    BOOST_TEST_MESSAGE( "carol changes her posting key with her active key" );
    const auto posting_key_2 = pq_key( "carol-posting-2" );
    {
      account_update2_operation op;
      op.account = "carol";
      op.posting = single_key_authority( pq_key_commitment( posting_key_2 ) );
      push_signed( op, { active_key } );
      generate_block();
    }
    require_failure( [&]{ push_signed( posting_op( "carol", "{\"old\":1}" ), { posting_key } ); }, "Missing Posting Authority" );
    push_signed( posting_op( "carol", "{\"new\":1}" ), { posting_key_2 } );
    generate_block();

    BOOST_TEST_MESSAGE( "A thief with carol's owner key changes it ..." );
    generate_blocks( db->head_block_time() + HIVE_OWNER_UPDATE_LIMIT );
    const auto thief_key = pq_key( "thief" );
    {
      account_update_operation op;
      op.account = "carol";
      op.owner = single_key_authority( pq_key_commitment( thief_key ) );
      op.memo_key = pq_memo_key_commitment( memo_key );
      push_signed( op, { owner_key } );
      generate_block();
    }
    BOOST_REQUIRE( ( db->get< account_authority_object, by_account >( "carol" ).get_owner().to_authority() ==
                     single_key_authority( pq_key_commitment( thief_key ) ) ) );

    BOOST_TEST_MESSAGE( "... and carol recovers the account through alice, proving the old and the new owner key" );
    const auto new_owner_key = pq_key( "carol-owner-2" );
    {
      request_account_recovery_operation op;
      op.recovery_account = "alice";
      op.account_to_recover = "carol";
      op.new_owner_authority = single_key_authority( pq_key_commitment( new_owner_key ) );
      push_transaction( op, alice_private_key );
      generate_block();
    }
    generate_blocks( db->head_block_time() + HIVE_OWNER_UPDATE_LIMIT );
    {
      recover_account_operation op;
      op.account_to_recover = "carol";
      op.new_owner_authority = single_key_authority( pq_key_commitment( new_owner_key ) );
      op.recent_owner_authority = single_key_authority( pq_key_commitment( owner_key ) );
      push_signed( op, { owner_key, new_owner_key } );
      generate_block();
    }
    BOOST_REQUIRE( ( db->get< account_authority_object, by_account >( "carol" ).get_owner().to_authority() ==
                     single_key_authority( pq_key_commitment( new_owner_key ) ) ) );

    BOOST_TEST_MESSAGE( "carol changes her recovery account with the new owner key" );
    {
      change_recovery_account_operation op;
      op.account_to_recover = "carol";
      op.new_recovery_account = HIVE_INIT_MINER_NAME;
      push_signed( op, { new_owner_key } );
      generate_block();
    }
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_SUITE_END()

// default clean_database_fixture: starts at HF29, needed by the hand-made blocks below (no inject_hardfork history)
struct pq_block_fixture : public clean_database_fixture
{
  pq_block_fixture( const config_arg_override_t& extra_config = config_arg_override_t() )
    : clean_database_fixture( shared_file_size_big, fc::optional< uint32_t >(), true, 9999, HIVE_INITIAL_TEST_SUPPLY,
                              HBD_INITIAL_TEST_SUPPLY, HP_INITIAL_TEST_SUPPLY, extra_config ) {}
  virtual ~pq_block_fixture() {}

  pack_type pack() const { return serialization_mode_controller::get_current_pack(); }

  // a custom_json by account, signed by key, registering it, with TaPoS set so it can go into a hand-made block
  signed_transaction pq_transaction( const std::string& account, const pq_private_key_type& key, const std::string& json )
  {
    custom_json_operation op;
    op.required_posting_auths.insert( account );
    op.id = "pq_test";
    op.json = json;
    signed_transaction tx;
    tx.set_expiration( db->head_block_time() + HIVE_MAX_TIME_UNTIL_EXPIRATION );
    tx.set_reference_block( db->head_block_id() );
    tx.operations.push_back( op );
    register_pq_key( tx, key );
    sign_pq( tx, key, db->get_chain_id(), pack() );
    return tx;
  }

  full_transaction_ptr full( const signed_transaction& tx )
  {
    return full_transaction_type::create_from_signed_transaction( tx, pack(), false );
  }

  // builds and signs a block on top of the head at the given slot
  std::shared_ptr< full_block_type > make_block( uint32_t slot, const std::vector< full_transaction_ptr >& transactions,
                                                 const block_header_extensions_type& extensions = block_header_extensions_type() )
  {
    block_header header;
    header.previous = db->head_block_id();
    header.timestamp = db->get_slot_time( slot );
    header.witness = db->get_scheduled_witness( slot );
    header.extensions = extensions;
    return full_block_type::create_from_block_header_and_transactions( header, transactions, &init_account_priv_key );
  }

  const checksum_type* witness_root_of( const signed_block& block )
  {
    for( const auto& e : block.extensions )
      if( e.which() == block_header_extensions::tag< pq_witness_root >::value )
        return &e.get< pq_witness_root >().merkle_root;
    return nullptr;
  }
};

BOOST_FIXTURE_TEST_SUITE( pq_block_tests, pq_block_fixture )

BOOST_AUTO_TEST_CASE( witness_root_and_weight )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice)(bob) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    vest( "bob", HIVE_asset( 100'000 ) );
    generate_block();
    BOOST_REQUIRE( db->has_hardfork( HIVE_HARDFORK_1_29_PQ_SIGNATURES ) );
    const auto alice_pq = pq_key( "alice" );
    {
      account_update2_operation op;
      op.account = "alice";
      op.posting = single_key_authority( pq_key_commitment( alice_pq ) );
      push_transaction( op, alice_private_key );
    }
    generate_block();

    BOOST_TEST_MESSAGE( "A block without post-quantum signatures has no witness root and weighs its size" );
    {
      auto head = get_chain_plugin().block_reader().get_block_by_number( db->head_block_num() );
      BOOST_REQUIRE( witness_root_of( head->get_block() ) == nullptr );
      BOOST_REQUIRE_EQUAL( head->get_block_weight(), head->get_uncompressed_block_size() );
    }

    BOOST_TEST_MESSAGE( "A produced block with a post-quantum transaction commits to its signatures separately" );
    signed_transaction tx = pq_transaction( "alice", alice_pq, "{\"n\":1}" );
    push_transaction( tx );
    // and a plain transaction next to it
    {
      custom_json_operation op;
      op.required_posting_auths.insert( "bob" );
      op.id = "plain";
      op.json = "{}";
      push_transaction( op, bob_post_key );
    }
    generate_block();
    auto block = get_chain_plugin().block_reader().get_block_by_number( db->head_block_num() );
    const signed_block& b = block->get_block();
    BOOST_REQUIRE_EQUAL( b.transactions.size(), 2u );
    const checksum_type* root = witness_root_of( b );
    BOOST_REQUIRE( root != nullptr );
    BOOST_REQUIRE( *root == *full_block_type::compute_pq_witness_root( block->get_full_transactions() ) );
    BOOST_REQUIRE( *root != b.transaction_merkle_root );
    BOOST_REQUIRE( b.transaction_merkle_root == full_block_type::compute_merkle_root( block->get_full_transactions() ) );
    db->validate_pq_witness_root( *block, 0 );

    const uint32_t size = block->get_uncompressed_block_size();
    const uint32_t weight = block->get_block_weight();
    BOOST_TEST_MESSAGE( "  block size " + std::to_string( size ) + " bytes, weight " + std::to_string( weight ) );
    BOOST_REQUIRE( weight < size );
    BOOST_REQUIRE( size - weight > fc::pq::mldsa44::signature_size / 2 );

    BOOST_TEST_MESSAGE( "Pruned: same id and transaction merkle root, no signatures, much smaller" );
    auto pruned = block->create_with_pq_signatures_stripped();
    BOOST_REQUIRE( pruned->get_block_id() == block->get_block_id() );
    BOOST_REQUIRE( !block_has_pq_signatures( pruned->get_block() ) );
    BOOST_REQUIRE( pruned->get_block().transaction_merkle_root == b.transaction_merkle_root );
    BOOST_REQUIRE( full_block_type::compute_merkle_root( pruned->get_full_transactions() ) == b.transaction_merkle_root );
    BOOST_REQUIRE( !full_block_type::compute_pq_witness_root( pruned->get_full_transactions() ) );
    BOOST_REQUIRE( fc::raw::pack_to_vector( pruned->get_block() ) == fc::raw::pack_to_vector( strip_pq_signatures( b ) ) );
    BOOST_TEST_MESSAGE( "  pruned size " + std::to_string( pruned->get_uncompressed_block_size() ) + " bytes" );
    BOOST_REQUIRE_EQUAL( size - pruned->get_uncompressed_block_size(), block->get_full_transactions()[0]->get_pq_witness_size() );
    // the key registration is not witness data: it survives pruning, so a replay rebuilds the registry
    BOOST_REQUIRE( find_pq_key_registrations( pruned->get_block().transactions[0] ) != nullptr );
    // the pruned copy weighs as much as the block (weight comes from the permanent signer list): replays agree
    BOOST_REQUIRE_EQUAL( pruned->get_block_weight(), weight );

    BOOST_TEST_MESSAGE( "A pruned block is refused with signature checks on, accepted without them (replay, checkpoint)" );
    require_failure( [&]{ db->validate_pq_witness_root( *pruned, 0 ); }, "does not carry (pruned)" );
    // a bad copy, not a bad block: the p2p layer blames the peer and fetches the block again elsewhere
    HIVE_REQUIRE_EXCEPTION( db->validate_pq_witness_root( *pruned, 0 ), "skip & skip_transaction_signatures",
                            block_body_mismatch_exception );
    db->validate_pq_witness_root( *pruned, database::skip_transaction_signatures );

    BOOST_TEST_MESSAGE( "Altered signatures keep the block id but break the witness root" );
    {
      signed_block altered = b;
      pq_signatures_extension ext = *find_pq_signatures( altered.transactions[0] );
      ext.signatures[0].get< mldsa44_signature >().signature.data[ 11 ] ^= 1;
      replace_pq_signatures( altered.transactions[0], ext );
      auto altered_block = full_block_type::create_from_signed_block( altered );
      BOOST_REQUIRE( altered_block->get_block_id() == block->get_block_id() );
      BOOST_REQUIRE( full_block_type::compute_merkle_root( altered_block->get_full_transactions() ) == b.transaction_merkle_root );
      require_failure( [&]{ db->validate_pq_witness_root( *altered_block, database::skip_transaction_signatures ); },
        "do not match its pq_witness_root" );
    }

    BOOST_TEST_MESSAGE( "Signatures without a witness root are refused" );
    {
      signed_block no_root = b;
      no_root.extensions.clear();
      auto no_root_block = full_block_type::create_from_signed_block( no_root );
      require_failure( [&]{ db->validate_pq_witness_root( *no_root_block, database::skip_transaction_signatures ); },
        "no pq_witness_root header extension" );
    }
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( pruned_blocks_apply_without_signature_checks )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    const auto alice_pq = pq_key( "alice" );
    {
      account_update2_operation op;
      op.account = "alice";
      op.posting = single_key_authority( pq_key_commitment( alice_pq ) );
      push_transaction( op, alice_private_key );
    }
    generate_block();
    db->clear_pending();

    const signed_transaction tx = pq_transaction( "alice", alice_pq, "{\"pruned\":true}" );
    const full_transaction_ptr full_tx = full( tx );
    const checksum_type root = *full_block_type::compute_pq_witness_root( { full_tx } );
    signed_transaction stripped = tx;
    (transaction&)stripped = strip_pq_signatures( tx );
    const full_transaction_ptr stripped_tx = full( stripped );
    BOOST_REQUIRE( stripped_tx->get_transaction_id() == full_tx->get_transaction_id() );
    BOOST_REQUIRE( stripped_tx->get_merkle_digest() == full_tx->get_merkle_digest() );
    BOOST_REQUIRE_EQUAL( stripped_tx->get_transaction_weight(), full_tx->get_transaction_weight() );

    block_header_extensions_type with_root;
    with_root.insert( block_header_extensions( pq_witness_root{ root } ) );

    BOOST_TEST_MESSAGE( "A live node refuses a block whose post-quantum signatures were pruned" );
    {
      auto pruned = make_block( 1, { stripped_tx }, with_root );
      HIVE_REQUIRE_EXCEPTION( push_block( pruned ), "skip & skip_transaction_signatures", block_body_mismatch_exception );
      BOOST_REQUIRE( !db->is_known_transaction( full_tx->get_transaction_id() ) );
    }

    BOOST_TEST_MESSAGE( "...a node applying it without signature checks (replay, below a checkpoint) accepts it" );
    auto pruned = make_block( 2, { stripped_tx }, with_root );
    push_block( pruned, database::skip_transaction_signatures ); // returns whether forks were switched
    BOOST_REQUIRE( db->head_block_id() == pruned->get_block_id() );
    BOOST_REQUIRE( db->is_known_transaction( full_tx->get_transaction_id() ) );

    BOOST_TEST_MESSAGE( "...and rebuilds the key registry from the registrations the pruned block kept" );
    BOOST_REQUIRE( db->find_pq_public_key( pq_key_commitment( alice_pq ) ).has_value() );

    BOOST_TEST_MESSAGE( "Live blocks after it verify signatures by that key against the rebuilt registry" );
    custom_json_operation op;
    op.required_posting_auths.insert( "alice" );
    op.id = "pq_test";
    op.json = "{\"after\":true}";
    signed_transaction next;
    next.set_expiration( db->head_block_time() + HIVE_MAX_TIME_UNTIL_EXPIRATION );
    next.operations.push_back( op );
    sign_pq( next, alice_pq, db->get_chain_id(), pack() );
    push_transaction( next );
    generate_block();
    BOOST_REQUIRE( db->is_known_transaction( next.id( pack() ) ) );

    BOOST_TEST_MESSAGE( "A block with a wrong witness root is refused even when its signatures are valid" );
    {
      signed_transaction t = pq_transaction( "alice", alice_pq, "{\"wrong_root\":true}" );
      block_header_extensions_type bogus;
      bogus.insert( block_header_extensions( pq_witness_root{ checksum_type::hash( std::string( "bogus" ) ) } ) );
      require_failure( [&]{ push_block( make_block( 1, { full( t ) }, bogus ) ); }, "do not match its pq_witness_root" );
      HIVE_REQUIRE_EXCEPTION( push_block( make_block( 1, { full( t ) }, bogus ) ), "*declared == *actual",
                              block_body_mismatch_exception );
    }
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( pq_witness_signing_key )
{
  try
  {
    const auto witness_pq = pq_key( "initminer-block-key" );
    const public_key_type witness_commitment = pq_key_commitment( witness_pq );
    db_plugin->add_pq_signing_key( witness_pq );

    BOOST_TEST_MESSAGE( "A memo key cannot become a witness signing key" );
    require_failure( [&]{ witness_create( HIVE_INIT_MINER_NAME, init_account_priv_key, "http://pq.example",
                                          pq_memo_key_commitment( pq_key( "memo" ) ), HIVE_asset( 1000 ) ); },
                     "A post-quantum memo key cannot be a witness signing key" );

    BOOST_TEST_MESSAGE( "initminer switches to a post-quantum block signing key (witness_update, signed by its active key)" );
    witness_create( HIVE_INIT_MINER_NAME, init_account_priv_key, "http://pq.example", witness_commitment, HIVE_asset( 1000 ) );
    generate_block();
    BOOST_REQUIRE( db->get_witness( HIVE_INIT_MINER_NAME ).signing_key == witness_commitment );

    BOOST_TEST_MESSAGE( "Its blocks carry pq_block_signer and pq_block_signature; other witnesses' blocks stay secp256k1" );
    std::shared_ptr< full_block_type > pq_block, classic_block;
    for( int i = 0; i < 3 * HIVE_MAX_WITNESSES && !( pq_block && classic_block ); ++i )
    {
      generate_block();
      auto head = get_chain_plugin().block_reader().get_block_by_number( db->head_block_num() );
      if( head->get_block_header().witness == HIVE_INIT_MINER_NAME )
        pq_block = head;
      else
        classic_block = head;
    }
    BOOST_REQUIRE( pq_block && classic_block );
    const signed_block_header& header = pq_block->get_block_header();
    BOOST_REQUIRE( find_pq_block_signer( header ) && find_pq_block_signer( header )->key == witness_commitment );
    BOOST_REQUIRE( find_pq_block_signature( header ) != nullptr );
    BOOST_REQUIRE( header.witness_signature == signature_type() );
    BOOST_REQUIRE( pq_block->get_signing_key() == witness_commitment );
    BOOST_REQUIRE( find_pq_block_signer( classic_block->get_block_header() ) == nullptr );
    BOOST_REQUIRE( classic_block->get_signing_key() == init_account_pub_key );
    const size_t signature_size = fc::raw::pack_size( block_header_extensions( *find_pq_block_signature( header ) ) );
    BOOST_TEST_MESSAGE( "  producer signature with public key: " + std::to_string( signature_size ) + " bytes per block, prunable" );

    BOOST_TEST_MESSAGE( "Pruned: same id and digest, same weight, applies only without signature checks" );
    const auto stripped = pq_block->create_with_pq_signatures_stripped();
    BOOST_REQUIRE( find_pq_block_signature( stripped->get_block_header() ) == nullptr );
    BOOST_REQUIRE( find_pq_block_signer( stripped->get_block_header() ) != nullptr );
    BOOST_REQUIRE( stripped->get_block_id() == pq_block->get_block_id() );
    BOOST_REQUIRE( full_block_type::create_from_uncompressed_block_data(
      std::unique_ptr< char[] >( [&]{ auto& r = stripped->get_uncompressed_block(); char* c = new char[ r.raw_size ]; memcpy( c, r.raw_bytes.get(), r.raw_size ); return c; }() ),
      stripped->get_uncompressed_block().raw_size )->get_block_id() == pq_block->get_block_id() ); // also recomputed from bytes
    BOOST_REQUIRE( stripped->get_digest() == pq_block->get_digest() );
    BOOST_REQUIRE_EQUAL( stripped->get_block_weight(), pq_block->get_block_weight() );
    BOOST_REQUIRE_EQUAL( pq_block->get_uncompressed_block_size() - stripped->get_uncompressed_block_size(), signature_size );
    HIVE_REQUIRE_EXCEPTION( db->validate_pq_block_signature( *stripped, 0 ), "skip & skip_witness_signature", block_body_mismatch_exception );
    db->validate_pq_block_signature( *stripped, database::skip_witness_signature );
    // APIs still show who produced it (the signer named in the id), without the signature to check
    BOOST_REQUIRE( stripped->get_producer_key() == witness_commitment );
    require_failure( [&]{ stripped->get_signing_key(); }, "missing (pruned block)" );

    BOOST_TEST_MESSAGE( "Restored from what pruning kept: byte for byte the produced block" );
    const auto restored = stripped->create_with_pq_signatures_restored( pq_block->get_pq_signatures() );
    BOOST_REQUIRE_EQUAL( restored->get_uncompressed_block_size(), pq_block->get_uncompressed_block_size() );
    BOOST_REQUIRE( memcmp( restored->get_uncompressed_block().raw_bytes.get(), pq_block->get_uncompressed_block().raw_bytes.get(),
                           restored->get_uncompressed_block_size() ) == 0 );
    BOOST_REQUIRE( restored->get_signing_key() == witness_commitment );

    BOOST_TEST_MESSAGE( "A copy with an altered signature has the same id: it is a bad copy, never a bad block" );
    signed_block altered = pq_block->get_block();
    {
      pq_block_signature sig = *find_pq_block_signature( altered );
      sig.signature.get< mldsa44_signature >().signature.data[ 100 ] ^= 1;
      altered.extensions.erase( block_header_extensions( *find_pq_block_signature( altered ) ) );
      altered.extensions.insert( block_header_extensions( sig ) );
    }
    const auto altered_block = full_block_type::create_from_signed_block( altered );
    BOOST_REQUIRE( altered_block->get_block_id() == pq_block->get_block_id() );
    require_bad_copy( [&]{ db->validate_pq_block_signature( *altered_block, 0 ); }, "is invalid" );

    BOOST_TEST_MESSAGE( "Another key's signature cannot be passed off: the signer is part of the id" );
    {
      signed_block other = pq_block->get_block();
      other.extensions.clear();
      for( const auto& e : pq_block->get_block().extensions )
        if( e.which() != block_header_extensions::tag< pq_block_signer >::value &&
            e.which() != block_header_extensions::tag< pq_block_signature >::value )
          other.extensions.insert( e );
      other.extensions.insert( block_header_extensions( pq_block_signer{ pq_key_commitment( pq_key( "mallory" ) ) } ) );
      BOOST_REQUIRE( full_block_type::create_from_signed_block( other )->get_block_id() != pq_block->get_block_id() );
      // and keeping the signer while swapping in mallory's signature over the right digest is a bad copy
      signed_block swapped = pq_block->get_block();
      swapped.extensions.erase( block_header_extensions( *find_pq_block_signature( swapped ) ) );
      swapped.extensions.insert( block_header_extensions( sign_pq_block( pq_block->get_digest(), pq_key( "mallory" ) ) ) );
      const auto swapped_block = full_block_type::create_from_signed_block( swapped );
      BOOST_REQUIRE( swapped_block->get_block_id() == pq_block->get_block_id() );
      require_bad_copy( [&]{ db->validate_pq_block_signature( *swapped_block, 0 ); }, "is invalid" );
    }

    BOOST_TEST_MESSAGE( "A post-quantum signed block with a secp256k1 witness_signature is a bad block (that field is in the id)" );
    {
      signed_block both = pq_block->get_block();
      both.witness_signature = init_account_priv_key.sign_compact( pq_block->get_digest() );
      const auto both_block = full_block_type::create_from_signed_block( both );
      BOOST_REQUIRE( both_block->get_block_id() != pq_block->get_block_id() );
      require_failure( [&]{ db->validate_pq_block_signature( *both_block, 0 ); }, "has a secp256k1 witness_signature" );
      try { db->validate_pq_block_signature( *both_block, 0 ); }
      catch( const block_body_mismatch_exception& ) { BOOST_FAIL( "must not be a bad copy" ); }
      catch( const fc::exception& ) {}
    }

    BOOST_TEST_MESSAGE( "Pushed through the normal path: the genuine block is accepted, a bad copy refused as bad copy" );
    {
      // pop back to below the post-quantum block, then push it again
      while( db->head_block_num() >= pq_block->get_block_num() )
        db->pop_block();
      db->clear_pending();
      require_bad_copy( [&]{ push_block( altered_block ); }, "is invalid" );
      HIVE_REQUIRE_EXCEPTION( push_block( stripped ), "skip & skip_witness_signature", block_body_mismatch_exception );
      push_block( pq_block );
      BOOST_REQUIRE( db->head_block_id() == pq_block->get_block_id() );
    }
    generate_block();

    BOOST_TEST_MESSAGE( "witness_set_properties is signed by the signing key itself: a post-quantum signature, registering it" );
    {
      witness_set_properties_operation op;
      op.owner = HIVE_INIT_MINER_NAME;
      op.props[ "key" ] = fc::raw::pack_to_vector( witness_commitment );
      op.props[ "url" ] = fc::raw::pack_to_vector( std::string( "http://pq2.example" ) );
      signed_transaction tx;
      tx.set_expiration( db->head_block_time() + HIVE_MAX_TIME_UNTIL_EXPIRATION );
      tx.operations.push_back( op );
      register_pq_key( tx, witness_pq );
      sign_pq( tx, witness_pq, db->get_chain_id(), pack() );
      push_transaction( tx );
      generate_block();
      BOOST_REQUIRE( std::string( db->get_witness( HIVE_INIT_MINER_NAME ).url.c_str() ) == "http://pq2.example" );
    }

    BOOST_TEST_MESSAGE( "Back to a secp256k1 key: production goes on" );
    witness_create( HIVE_INIT_MINER_NAME, init_account_priv_key, "http://pq.example", init_account_pub_key, HIVE_asset( 1000 ) );
    generate_blocks( 2 * HIVE_MAX_WITNESSES );
    BOOST_REQUIRE( db->get_witness( HIVE_INIT_MINER_NAME ).signing_key == init_account_pub_key );
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_SUITE_END()

// a node that keeps post-quantum signatures only for the newest 40 blocks
struct pq_pruning_fixture : public pq_block_fixture
{
  static constexpr uint32_t retention = 40;
  pq_pruning_fixture() : pq_block_fixture( { config_line_t( { "block-log-pq-signature-retention", { std::to_string( retention ) } } ) } ) {}
  virtual ~pq_pruning_fixture() {}

  fc::path witness_dir() const { return theApp.data_dir() / "blockchain" / "pq_witnesses"; }

  size_t witness_files() const
  {
    size_t n = 0;
    if( fc::exists( witness_dir() ) )
      for( fc::directory_iterator it( witness_dir() ), end; it != end; ++it )
        ++n;
    return n;
  }
};

BOOST_FIXTURE_TEST_SUITE( pq_pruning_tests, pq_pruning_fixture )

BOOST_AUTO_TEST_CASE( rolling_window )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
    vest( "alice", HIVE_asset( 100'000 ) ); // key registrations pay persistent state RC
    generate_block();
    const auto alice_pq = pq_key( "alice" );
    {
      account_update2_operation op;
      op.account = "alice";
      op.posting = single_key_authority( pq_key_commitment( alice_pq ) );
      push_transaction( op, alice_private_key );
    }
    generate_block();

    push_transaction( pq_transaction( "alice", alice_pq, "{\"window\":1}" ) );
    generate_block();
    const uint32_t block_num = db->head_block_num();
    const auto produced = get_chain_plugin().block_reader().get_block_by_number( block_num );
    BOOST_REQUIRE( block_has_pq_signatures( produced->get_block() ) );
    const block_id_type id = produced->get_block_id();
    const uint32_t weight = produced->get_block_weight();

    BOOST_TEST_MESSAGE( "Once irreversible, the block goes to the block log without signatures, which are kept aside" );
    for( int i = 0; i < 200 && db->get_last_irreversible_block_num() < block_num; ++i )
      generate_block();
    BOOST_REQUIRE( db->get_last_irreversible_block_num() >= block_num );
    BOOST_REQUIRE( witness_files() > 0 );

    BOOST_TEST_MESSAGE( "Within the window the node still serves the full block" );
    {
      const auto served = get_chain_plugin().block_reader().get_block_by_number( block_num );
      BOOST_REQUIRE( served->get_block_id() == id );
      BOOST_REQUIRE( block_has_pq_signatures( served->get_block() ) );
      db->validate_pq_witness_root( *served, 0 ); // fully verifiable
    }

    BOOST_TEST_MESSAGE( "Beyond the window the signatures are dropped, and the block is served pruned" );
    for( int i = 0; i < 400 && db->get_last_irreversible_block_num() < block_num + 2 * retention; ++i )
      generate_block();
    BOOST_REQUIRE( db->get_last_irreversible_block_num() >= block_num + 2 * retention );
    {
      const auto served = get_chain_plugin().block_reader().get_block_by_number( block_num );
      BOOST_REQUIRE( served->get_block_id() == id );
      BOOST_REQUIRE( !block_has_pq_signatures( served->get_block() ) );
      BOOST_REQUIRE_EQUAL( served->get_block_weight(), weight );
      BOOST_REQUIRE( served->get_block().transaction_merkle_root ==
                     full_block_type::compute_merkle_root( served->get_full_transactions() ) );
      db->validate_pq_witness_root( *served, database::skip_transaction_signatures );
    }
    // no signatures left in the window: no file left either
    BOOST_REQUIRE_EQUAL( witness_files(), 0u );

    BOOST_TEST_MESSAGE( "Signatures by the key still verify live: the registry survived pruning" );
    custom_json_operation op;
    op.required_posting_auths.insert( "alice" );
    op.id = "pq_test";
    op.json = "{\"window\":2}";
    signed_transaction next;
    next.set_expiration( db->head_block_time() + HIVE_MAX_TIME_UNTIL_EXPIRATION );
    next.operations.push_back( op );
    sign_pq( next, alice_pq, db->get_chain_id(), pack() );
    push_transaction( next );
    generate_block();
    validate_database();
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_SUITE_END()

#endif
