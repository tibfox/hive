#include <hive/chain/pq_witness_store.hpp>

#include <fc/io/raw.hpp>
#include <fc/log/logger.hpp>

#include <boost/filesystem.hpp>

#include <cstdio>
#include <fstream>

namespace hive { namespace chain {

namespace
{
  const std::string file_prefix( "pq_witnesses_" );
  const std::string file_suffix( ".bin" );

  /// first block number of a store file name, or -1
  int64_t file_of( const fc::path& file )
  {
    const std::string name = file.filename().string();
    if( name.size() <= file_prefix.size() + file_suffix.size() || name.rfind( file_prefix, 0 ) != 0 ||
        name.compare( name.size() - file_suffix.size(), file_suffix.size(), file_suffix ) != 0 )
      return -1;
    const std::string number = name.substr( file_prefix.size(), name.size() - file_prefix.size() - file_suffix.size() );
    if( number.empty() || number.find_first_not_of( "0123456789" ) != std::string::npos )
      return -1;
    return std::stoll( number );
  }

}

/// what one record of the store holds: the post-quantum signatures of one block, by transaction index
struct pq_witness_record_transaction
{
  uint32_t                                  transaction_index = 0;
  hive::protocol::pq_signatures_extension   signatures;
};

struct pq_witness_record
{
  std::vector< pq_witness_record_transaction >              transactions;
  std::optional< hive::protocol::pq_block_signature >       block_signature; ///< of a block signed with a post-quantum key
};

} } // hive::chain

FC_REFLECT( hive::chain::pq_witness_record_transaction, (transaction_index)(signatures) )
FC_REFLECT( hive::chain::pq_witness_record, (transactions)(block_signature) )

namespace hive { namespace chain {

fc::path pq_witness_store::file_path( uint32_t file ) const
{
  return _dir / ( file_prefix + std::to_string( file ) + file_suffix );
}

uint32_t pq_witness_store::file_blocks() const
{
  return std::max< uint32_t >( 1, std::min< uint32_t >( MAX_FILE_BLOCKS, _retention_blocks / 14 ) );
}

void pq_witness_store::open( const fc::path& dir, uint32_t retention_blocks, bool writable )
{
  std::lock_guard< std::mutex > guard( _mutex );
  _dir = dir;
  _retention_blocks = retention_blocks;
  _writable = writable;
  _index.clear();
  _files.clear();
  _open = true;
  if( writable && retention_blocks > 0 )
    fc::create_directories( dir );
  if( !fc::exists( dir ) )
    return;
  for( fc::directory_iterator it( dir ), end; it != end; ++it )
  {
    const int64_t file = file_of( *it );
    if( file >= 0 )
      load_file( (uint32_t)file );
  }
  if( !_index.empty() )
    ilog( "Post-quantum signatures kept for ${n} blocks (${first} to ${last}), retention ${r} blocks",
          ("n", _index.size())("first", _index.begin()->first)("last", _index.rbegin()->first)("r", retention_blocks) );
}

void pq_witness_store::load_file( uint32_t first_block )
{
  const fc::path file = file_path( first_block );
  std::ifstream in( file.string(), std::ios::binary );
  uint64_t offset = 0;
  const uint64_t file_size = fc::file_size( file );
  while( offset + 8 <= file_size )
  {
    uint32_t header[2];
    in.read( reinterpret_cast< char* >( header ), sizeof( header ) );
    if( !in || offset + 8 + header[1] > file_size )
      break;
    _index[ header[0] ] = location{ first_block, offset + 8, header[1] };
    uint32_t& newest = _files[ first_block ];
    newest = std::max( newest, header[0] );
    offset += 8 + header[1];
    in.seekg( offset );
  }
  if( offset != file_size )
  {
    wlog( "Torn record at the end of ${f} (crash while writing), ${n} bytes dropped", ("f", file)("n", file_size - offset) );
    in.close();
    if( _writable )
      boost::filesystem::resize_file( file.string(), offset );
  }
}

void pq_witness_store::close()
{
  std::lock_guard< std::mutex > guard( _mutex );
  _index.clear();
  _files.clear();
  _open = false;
}

std::shared_ptr<full_block_type> pq_witness_store::store_and_strip( const std::shared_ptr<full_block_type>& block )
{
  if( !is_pruning() )
    return block;
  const full_block_type::pq_block_witness signatures = block->get_pq_signatures();
  if( signatures.empty() )
    return block;

  pq_witness_record record;
  for( const auto& s : signatures.transaction_signatures )
    record.transactions.push_back( { s.first, s.second } );
  record.block_signature = signatures.block_signature;
  const std::vector< char > packed = fc::raw::pack_to_vector( record );
  const uint32_t block_num = block->get_block_num();
  {
    std::lock_guard< std::mutex > guard( _mutex );
    // continue the newest file while it covers fewer than file_blocks() blocks, else start one named after this block
    uint32_t first_block = block_num;
    if( !_files.empty() && _files.rbegin()->first <= block_num && block_num < _files.rbegin()->first + file_blocks() )
      first_block = _files.rbegin()->first;
    const fc::path file = file_path( first_block );
    const uint64_t offset = fc::exists( file ) ? fc::file_size( file ) : 0;
    // signatures first, block log second: a crash in between leaves signatures of a block that is written again
    // after restart (the newer record wins), never a pruned block whose signatures are lost
    std::ofstream out( file.string(), std::ios::binary | std::ios::app );
    const uint32_t header[2] = { block_num, (uint32_t)packed.size() };
    out.write( reinterpret_cast< const char* >( header ), sizeof( header ) );
    out.write( packed.data(), packed.size() );
    out.flush();
    FC_ASSERT( out.good(), "Unable to write post-quantum signatures of block ${n} to ${f}", ("n", block_num)("f", file) );
    _index[ block_num ] = location{ first_block, offset + 8, (uint32_t)packed.size() };
    uint32_t& newest = _files[ first_block ];
    newest = std::max( newest, block_num );
  }
  return block->create_with_pq_signatures_stripped();
}

std::shared_ptr<full_block_type> pq_witness_store::restore( const std::shared_ptr<full_block_type>& block ) const
{
  if( !block )
    return block;
  std::vector< char > packed;
  {
    std::lock_guard< std::mutex > guard( _mutex );
    if( _index.empty() )
      return block;
    auto it = _index.find( block->get_block_num() );
    if( it == _index.end() )
      return block;
    std::ifstream in( file_path( it->second.file ).string(), std::ios::binary );
    in.seekg( it->second.offset );
    packed.resize( it->second.size );
    in.read( packed.data(), packed.size() );
    if( !in )
    {
      elog( "Unable to read post-quantum signatures of block ${n}", ("n", block->get_block_num()) );
      return block;
    }
  }
  try
  {
    if( hive::protocol::block_has_pq_signatures( block->get_block() ) ||
        hive::protocol::find_pq_block_signature( block->get_block_header() ) != nullptr )
      return block; // not pruned (written before pruning was switched on)
    pq_witness_record record;
    fc::raw::unpack_from_vector( packed, record );
    full_block_type::pq_block_witness signatures;
    for( const auto& t : record.transactions )
      signatures.transaction_signatures.emplace_back( t.transaction_index, t.signatures );
    signatures.block_signature = record.block_signature;
    return block->create_with_pq_signatures_restored( signatures );
  }
  catch( const fc::exception& e )
  {
    // never serve something that does not match the header: serve the pruned block instead
    elog( "Kept post-quantum signatures of block ${n} are unusable: ${e}", ("n", block->get_block_num())("e", e.to_string()) );
    return block;
  }
}

void pq_witness_store::prune( uint32_t head_block_num )
{
  if( !is_pruning() || head_block_num <= _retention_blocks )
    return;
  const uint32_t oldest_kept = head_block_num - _retention_blocks + 1;
  std::lock_guard< std::mutex > guard( _mutex );
  // whole files only, once their newest block is out of the window
  while( !_files.empty() && _files.begin()->second < oldest_kept )
  {
    const uint32_t first_block = _files.begin()->first;
    const uint32_t newest = _files.begin()->second;
    _index.erase( _index.lower_bound( first_block ), _index.upper_bound( newest ) );
    _files.erase( _files.begin() );
    fc::remove( file_path( first_block ) );
    ilog( "Dropped post-quantum signatures of blocks ${f} to ${n} (retention ${r} blocks)",
          ("f", first_block)("n", newest)("r", _retention_blocks) );
  }
}

void pq_witness_store::wipe( const fc::path& dir )
{
  if( !fc::exists( dir ) )
    return;
  for( fc::directory_iterator it( dir ), end; it != end; ++it )
    if( file_of( *it ) >= 0 )
      fc::remove( *it );
}

bool pq_witness_store::has_signatures_of( uint32_t block_num ) const
{
  std::lock_guard< std::mutex > guard( _mutex );
  return _index.count( block_num ) > 0;
}

size_t pq_witness_store::stored_block_count() const
{
  std::lock_guard< std::mutex > guard( _mutex );
  return _index.size();
}

} } // hive::chain
