// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_POLICY_FEES_BLOCK_CHUNKS_H
#define BITCOIN_POLICY_FEES_BLOCK_CHUNKS_H

#include <kernel/mempool_entry.h>
#include <primitives/transaction.h>
#include <util/feefrac.h>

#include <span>
#include <vector>

/** Reconstruct chunks from a validated, topologically ordered block.
 * fees contains the actual fee and sigops-adjusted weight for each transaction,
 * including an unused entry for the coinbase. An empty span supplies no evidence.
 * Clusters beyond the linearizer's transaction limit are omitted in their entirety;
 * they must not establish successes, but do not prevent learning from other clusters.
 */
std::vector<MemPoolChunk> CalculateBlockChunks(std::span<const CTransactionRef> transactions,
                                             std::span<const FeePerWeight> fees);

#endif // BITCOIN_POLICY_FEES_BLOCK_CHUNKS_H
