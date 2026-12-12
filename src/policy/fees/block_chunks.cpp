// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <policy/fees/block_chunks.h>

#include <cluster_linearize.h>
#include <random.h>
#include <txgraph.h>
#include <util/bitset.h>
#include <util/check.h>
#include <util/hasher.h>

#include <map>

std::vector<MemPoolChunk> CalculateBlockChunks(std::span<const CTransactionRef> transactions,
                                             std::span<const FeePerWeight> fees)
{
    if (fees.empty()) return {};
    Assert(fees.size() == transactions.size());
    // Find complete connected components before applying the linearizer's limit.
    // Trimming an oversized cluster could fabricate a match for a tracked subset.
    std::map<Txid, size_t> by_txid;
    std::vector<std::vector<size_t>> neighbors(transactions.size());
    for (size_t i{0}; i < transactions.size(); ++i) {
        const auto& tx = *transactions[i];
        if (tx.IsCoinBase()) continue;
        Assert(fees[i].fee >= 0 && fees[i].size > 0);
        for (const auto& input : tx.vin) {
            if (const auto parent = by_txid.find(input.prevout.hash); parent != by_txid.end()) {
                neighbors[i].push_back(parent->second);
                neighbors[parent->second].push_back(i);
            }
        }
        by_txid.emplace(tx.GetHash(), i);
    }

    FastRandomContext rng;
    std::vector<bool> visited(transactions.size());
    std::vector<cluster_linearize::DepGraphIndex> positions(transactions.size());
    std::vector<size_t> members;
    std::vector<MemPoolChunk> result;
    for (size_t i{0}; i < transactions.size(); ++i) {
        if (visited[i] || transactions[i]->IsCoinBase()) continue;
        members.clear();
        members.push_back(i);
        visited[i] = true;
        for (size_t j{0}; j < members.size(); ++j) {
            for (const auto neighbor : neighbors[members[j]]) {
                if (visited[neighbor]) continue;
                visited[neighbor] = true;
                members.push_back(neighbor);
            }
        }
        if (members.size() > MAX_CLUSTER_COUNT_LIMIT) continue;
        if (members.size() == 1) {
            result.emplace_back(fees[i], GetHashFromWitnesses({transactions[i]->GetWitnessHash()}));
            continue;
        }

        using Set = BitSet<MAX_CLUSTER_COUNT_LIMIT>;
        cluster_linearize::DepGraph<Set> graph;
        for (const auto member : members) positions[member] = graph.AddTransaction(fees[member]);
        for (const auto member : members) {
            Set parents;
            for (const auto neighbor : neighbors[member]) {
                if (neighbor < member) parents.Set(positions[neighbor]);
            }
            graph.AddDependencies(parents, positions[member]);
        }
        // Bound work per cluster; exact matching remains conservative when the
        // resulting linearization differs from the one observed in the mempool.
        const auto [linearization, optimal, cost] = cluster_linearize::Linearize(
            graph, /*max_cost=*/75'000, rng.rand64(),
            [&](auto a, auto b) { return transactions[members[a]]->GetHash() <=> transactions[members[b]]->GetHash(); });
        for (const auto& chunk : cluster_linearize::ChunkLinearizationInfo(graph, linearization)) {
            std::vector<Wtxid> witnesses;
            witnesses.reserve(chunk.transactions.Count());
            for (const auto member : chunk.transactions) witnesses.push_back(transactions[members[member]]->GetWitnessHash());
            const auto count = witnesses.size();
            result.emplace_back(chunk.feerate, GetHashFromWitnesses(std::move(witnesses)), false, count);
        }
    }
    return result;
}
