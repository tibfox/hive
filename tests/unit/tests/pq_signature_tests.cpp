#ifdef IS_TEST_NET

#include <boost/test/unit_test.hpp>

#include <hive/chain/detail/state/account_object.hpp>
#include <hive/chain/detail/state/account_object_multiindex.hpp>
#include <hive/chain/full_transaction.hpp>

#include <hive/protocol/pq_signatures.hpp>
#include <hive/protocol/transaction.hpp>

#include <fc/crypto/pq_dsa.hpp>

#include "../db_fixture/clean_database_fixture.hpp"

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

pq_private_key_type pq_key( const std::string& name )
{
  return fc::sha256::hash( "pq-test-key-" + name );
}

authority single_key_authority( const public_key_type& key )
{
  return authority( 1, key, 1 );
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

  // pushes op signed with the given post-quantum keys first, then the given secp256k1 keys
  full_transaction_ptr push_signed( const operation& op, const std::vector< pq_private_key_type >& pq_keys,
                                    const std::vector< fc::ecc::private_key >& ecc_keys = {} )
  {
    signed_transaction tx = make_transaction( op );
    for( const auto& k : pq_keys )
      sign_pq( tx, k, db->get_chain_id(), pack() );
    return push_transaction( tx, ecc_keys );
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
    generate_block();

    for( pack_type p : { pack_type::legacy, pack_type::hf26 } )
    {
      serialization_mode_controller::pack_guard guard( p );
      BOOST_TEST_MESSAGE( std::string( "Pack type: " ) + ( p == pack_type::legacy ? "legacy" : "hf26" ) );

      signed_transaction tx = make_transaction( active_op( "alice", HIVE_INIT_MINER_NAME ) );
      const digest_type digest = tx.digest( p );
      const transaction_id_type id = tx.id( p );
      const digest_type sig_digest = tx.sig_digest( db->get_chain_id(), p );
      const digest_type merkle = tx.merkle_digest( p );

      sign_pq( tx, pq_key( "alice" ), db->get_chain_id(), p );
      sign_pq( tx, pq_key( "bob" ), db->get_chain_id(), p );
      BOOST_REQUIRE_EQUAL( pq_signature_count( tx ), 2u );

      BOOST_TEST_MESSAGE( "  digest, id and signature digest ignore post-quantum signatures; the merkle digest does not" );
      BOOST_REQUIRE( tx.digest( p ) == digest );
      BOOST_REQUIRE( tx.id( p ) == id );
      BOOST_REQUIRE( tx.sig_digest( db->get_chain_id(), p ) == sig_digest );
      BOOST_REQUIRE( tx.merkle_digest( p ) != merkle );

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
    }
  }
  FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE( commitments_can_be_registered_before_the_hardfork )
{
  try
  {
    ACTORS( DEFAULT_VESTING, (alice) );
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
      t.extensions.clear();
      t.extensions.insert( transaction_extension( ext ) );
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
    generate_block();
    inject_hardfork( HIVE_HARDFORK_1_29 );
    const auto alice_pq = pq_key( "alice" );
    set_posting( "alice", single_key_authority( pq_key_commitment( alice_pq ) ), alice_private_key );
    generate_block();

    BOOST_TEST_MESSAGE( "The same post-quantum key twice is a duplicate signature" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      sign_pq( t, alice_pq, db->get_chain_id(), pack() );
      require_failure( [&]{ push_transaction( t ); }, "Duplicate signature" );
    }

    BOOST_TEST_MESSAGE( "An empty post-quantum signatures extension is invalid" );
    {
      signed_transaction t = make_transaction( posting_op( "alice" ) );
      t.extensions.insert( transaction_extension( pq_signatures_extension() ) );
      require_failure( [&]{ push_transaction( t ); }, "must not be empty" );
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

BOOST_AUTO_TEST_SUITE_END()

#endif
