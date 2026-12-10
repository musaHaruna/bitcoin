// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <policy/fees/block_chunks.h>
#include <test/util/setup_common.h>
#include <util/hasher.h>

#include <boost/test/unit_test.hpp>

namespace {
CTransactionRef Transaction(uint32_t id, const std::vector<CTransactionRef>& parents = {})
{
    CMutableTransaction tx;
    tx.nLockTime = id;
    for (const auto& parent : parents) tx.vin.emplace_back(COutPoint{parent->GetHash(), 0});
    if (tx.vin.empty()) tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}), id});
    tx.vout.emplace_back(1000, CScript{});
    return MakeTransactionRef(tx);
}

uint256 Hash(const std::vector<CTransactionRef>& transactions)
{
    std::vector<Wtxid> witnesses;
    for (const auto& tx : transactions) witnesses.push_back(tx->GetWitnessHash());
    return GetHashFromWitnesses(std::move(witnesses));
}
}

BOOST_FIXTURE_TEST_SUITE(block_chunks_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(sponsorship_changes_membership)
{
    const auto a = Transaction(1), b = Transaction(2, {a}), c = Transaction(3, {b});
    const std::vector<CTransactionRef> transactions{a, b, c};
    // A low-paying descendant remains separate; its presence does not invalidate AB.
    auto chunks = CalculateBlockChunks(transactions, std::vector<FeePerWeight>{{100, 400}, {900, 400}, {100, 400}});
    BOOST_REQUIRE_EQUAL(chunks.size(), 2U);
    BOOST_CHECK(chunks[0].m_chunk_hash == Hash({a, b}));
    BOOST_CHECK(chunks[0].m_fee_rate == FeeFrac(1000, 800));
    BOOST_CHECK(chunks[1].m_chunk_hash == Hash({c}));
    // A paying descendant merges with AB. Full inclusion of AB is not a chunk match.
    chunks = CalculateBlockChunks(transactions, std::vector<FeePerWeight>{{100, 400}, {900, 400}, {2000, 400}});
    BOOST_REQUIRE_EQUAL(chunks.size(), 1U);
    BOOST_CHECK(chunks[0].m_chunk_hash == Hash(transactions));
    BOOST_CHECK(chunks[0].m_fee_rate == FeeFrac(3000, 1200));
    // Adjusted weight, not just fee, determines whether C sponsors AB.
    chunks = CalculateBlockChunks(transactions, std::vector<FeePerWeight>{{100, 400}, {900, 400}, {2000, 4000}});
    BOOST_REQUIRE_EQUAL(chunks.size(), 2U);
    BOOST_CHECK(chunks[0].m_chunk_hash == Hash({a, b}));
}

BOOST_AUTO_TEST_CASE(oversized_cluster_does_not_hide_independent_evidence)
{
    std::vector<CTransactionRef> transactions{Transaction(1)};
    std::vector<FeePerWeight> fees{{100, 400}};
    for (uint32_t i{1}; i <= MAX_CLUSTER_COUNT_LIMIT; ++i) {
        transactions.push_back(Transaction(i + 1, {transactions.back()}));
        fees.emplace_back(100, 400);
        if (transactions.size() == MAX_CLUSTER_COUNT_LIMIT) {
            const auto supported = CalculateBlockChunks(transactions, fees);
            BOOST_CHECK_EQUAL(supported.size(), MAX_CLUSTER_COUNT_LIMIT);
        }
    }
    const auto independent = Transaction(1000);
    transactions.push_back(independent);
    fees.emplace_back(1000, 400);
    const auto chunks = CalculateBlockChunks(transactions, fees);
    BOOST_REQUIRE_EQUAL(chunks.size(), 1U);
    BOOST_CHECK(chunks[0].m_chunk_hash == Hash({independent}));
    BOOST_CHECK(CalculateBlockChunks(transactions, {}).empty());
}

BOOST_AUTO_TEST_CASE(multiple_parents_and_coinbase)
{
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(1000, CScript{});
    const auto a = Transaction(1), b = Transaction(2), child = Transaction(3, {a, b});
    const std::vector<CTransactionRef> transactions{MakeTransactionRef(cb), a, b, child};
    const auto chunks = CalculateBlockChunks(transactions, std::vector<FeePerWeight>{{}, {100, 400}, {100, 400}, {10000, 400}});
    BOOST_REQUIRE_EQUAL(chunks.size(), 1U);
    BOOST_CHECK(chunks[0].m_chunk_hash == Hash({a, b, child}));
    BOOST_CHECK_EQUAL(chunks[0].m_member_count, 3U);
    BOOST_CHECK(chunks[0].m_fee_rate == FeeFrac(10200, 1200));
}

BOOST_AUTO_TEST_SUITE_END()
