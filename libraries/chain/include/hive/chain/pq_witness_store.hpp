#pragma once

#include <hive/chain/full_block.hpp>

#include <fc/filesystem.hpp>

#include <map>
#include <mutex>

namespace hive { namespace chain {

/**
 * Rolling window of post-quantum signatures next to the block log (PROTOTYPE, see hive/protocol/pq_signatures.hpp).
 *
 * A node that prunes post-quantum signatures writes every irreversible block to the block log without them, and keeps
 * the signatures of the last N blocks here. Reading a block within the window puts them back, so the node serves full
 * blocks to peers and APIs; older blocks are served pruned (same id, header and transaction merkle root) and replay
 * exactly like full ones.
 *
 * Storage: append-only files covering consecutive blocks (pq_witnesses_<first block>.bin), each about 1/14 of the window
 * and at most a day (MAX_FILE_BLOCKS), records of [block number u32][size u32][packed signatures]. A file is deleted once
 * all of its blocks are older than the window. A torn last record (crash) is cut off when the store is opened for
 * writing.
 */
class pq_witness_store
{
public:
  static constexpr uint32_t MAX_FILE_BLOCKS = 28800; // one day of blocks

  /// @param retention_blocks how many of the newest blocks keep their signatures; 0: prune nothing, keep everything
  /// in the block log (the store is still read if it exists, e.g. after pruning was switched off)
  void open( const fc::path& dir, uint32_t retention_blocks, bool writable );
  void close();

  bool is_pruning() const { return _writable && _retention_blocks > 0; }
  uint32_t get_retention_blocks() const { return _retention_blocks; }

  /// When pruning: keeps the post-quantum signatures of @p block and returns the copy to write to the block log
  /// (without them); otherwise, or for a block without any, returns @p block.
  std::shared_ptr<full_block_type> store_and_strip( const std::shared_ptr<full_block_type>& block );

  /// @p block with its post-quantum signatures put back if they are kept here, otherwise @p block as it is
  std::shared_ptr<full_block_type> restore( const std::shared_ptr<full_block_type>& block ) const;

  /// drops the signatures of blocks older than the window, given the newest block number
  void prune( uint32_t head_block_num );

  /// deletes every file of the store in @p dir
  static void wipe( const fc::path& dir );

  bool has_signatures_of( uint32_t block_num ) const;
  size_t stored_block_count() const;

private:
  struct location
  {
    uint32_t file = 0;   // first block number of the file (its name)
    uint64_t offset = 0; // of the packed signatures
    uint32_t size = 0;
  };

  fc::path file_path( uint32_t file ) const;
  void load_file( uint32_t file );
  uint32_t file_blocks() const;

  mutable std::mutex              _mutex;
  fc::path                        _dir;
  uint32_t                        _retention_blocks = 0;
  bool                            _writable = false;
  bool                            _open = false;
  std::map< uint32_t, location >  _index; // block number -> record
  std::map< uint32_t, uint32_t >  _files; // first block number of a file -> newest block number in it
};

} } // hive::chain
