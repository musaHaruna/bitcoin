// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <kernel/mempool_entry.h>
#include <kernel/mempool_removal_reason.h>
#include <policy/fees/estimator_man.h>
#include <primitives/block.h>
#include <random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txmempool.h>
#include <util/hasher.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

class MempoolUpdatesListener : public CValidationInterface
{
public:
    std::vector<MemPoolChunksUpdate> updates;
    void MempoolUpdated(const MemPoolChunksUpdate& update) override { updates.push_back(update); }
};

struct MemPoolUpdateSetup : TestingSetup {
    MempoolUpdatesListener listener;
    CTxMemPool& mpool;
    TestMemPoolEntryHelper entry;
    MemPoolUpdateSetup()
        : TestingSetup{ChainType::REGTEST, TestOpts{.setup_net = false}},
          mpool{*Assert(m_node.mempool)}
    {
        // Finish setup notifications before collecting this test's updates.
        Sync();
        m_node.validation_signals->RegisterValidationInterface(&listener);
    }
    ~MemPoolUpdateSetup()
    {
        m_node.validation_signals->UnregisterValidationInterface(&listener);
        Sync();
    }

    void Sync() { m_node.validation_signals->SyncWithValidationInterfaceQueue(); }

    void ClearUpdates()
    {
        Sync();
        listener.updates.clear();
    }

    MemPoolChunksUpdate TakeUpdate()
    {
        Sync();
        BOOST_REQUIRE_EQUAL(listener.updates.size(), 1U);
        auto update = std::move(listener.updates.front());
        listener.updates.clear();
        return update;
    }

    void Add(const CTxMemPoolEntry& tx_entry)
    {
        LOCK2(cs_main, mpool.cs);
        TryAddToMempool(mpool, tx_entry);
    }

    void AddWithContext(const CTxMemPoolEntry& entry, MemPoolObservationContext context)
    {
        LOCK2(cs_main, mpool.cs);
        auto changeset = mpool.GetChangeSet();
        changeset->StageAddition(
            entry.GetSharedTx(), entry.GetFee(), entry.GetTime().count(),
            entry.GetHeight(), entry.GetSequence(), entry.GetSpendsCoinbase(),
            entry.GetSigOpCost(), entry.GetLockPoints());
        BOOST_REQUIRE(changeset->CheckMemPoolPolicyLimits());
        changeset->Apply(context);
    }

    std::vector<RemovedMempoolTransactionInfo> BlockRemoval(
        const std::vector<CTransactionRef>& transactions, unsigned int height,
        std::vector<FeePerWeight> fees = {})
    {
        LOCK2(cs_main, mpool.cs);
        if (fees.empty()) {
            for (const auto& tx : transactions) {
                if (tx->IsCoinBase()) {
                    fees.emplace_back();
                    continue;
                }
                const auto entry = mpool.mapTx.find(tx->GetHash());
                if (entry == mpool.mapTx.end()) {
                    fees.clear();
                    break;
                }
                fees.emplace_back(entry->GetFee(), entry->GetAdjustedWeight());
            }
        }
        return mpool.removeForBlock(transactions, MemPoolObservationContext{height, true, false}, fees);
    }
};

static size_t ConfirmedCount(const MemPoolChunksUpdate& update)
{
    return std::ranges::count(update.old_chunks, MemPoolChunkEndReason::CONFIRMED,
                             [](const auto& ending) { return ending.second; });
}

BOOST_FIXTURE_TEST_SUITE(mempool_update_tests, MemPoolUpdateSetup)

static FastRandomContext det_rand{true};

static CMutableTransaction ConstructTx(CAmount value = 1 * COIN, std::optional<COutPoint> prev_out = std::nullopt)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    if (prev_out) {
        tx.vin[0].prevout = prev_out.value();
    } else {
        tx.vin[0].prevout = COutPoint{Txid::FromUint256(det_rand.rand256()), 0};
    }
    tx.vout.resize(1);
    tx.vout[0].nValue = value;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

static uint256 ExpectedChunkHash(const std::vector<CMutableTransaction>& txs)
{
    std::vector<Wtxid> wtxids;
    wtxids.reserve(txs.size());
    for (const auto& tx : txs) {
        wtxids.emplace_back(CTransaction(tx).GetWitnessHash());
    }
    return GetHashFromWitnesses(std::move(wtxids));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_NormalAddition)
{
    auto tx = ConstructTx();
    CAmount fee{100};
    auto tx_entry = entry.Fee(fee).FromTx(tx);
    int32_t size{tx_entry.GetAdjustedWeight()};
    FeeFrac expected_fee_rate{fee, size};
    Add(tx_entry);
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::TRANSACTIONS);
    BOOST_CHECK(update.old_chunks.empty());
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(update.new_chunks[0].m_chunk_hash, ExpectedChunkHash({tx}));
    BOOST_CHECK(update.new_chunks[0].m_fee_rate == expected_fee_rate);
    // The synthetic helper supplied no validation context for fee estimation.
    BOOST_CHECK(!update.new_chunks[0].m_fee_estimation_eligible);
    // Child pays for low-fee parent
    auto parent_tx = ConstructTx();
    CAmount parent_fee{100};
    auto parent_entry = entry.Fee(parent_fee).FromTx(parent_tx);
    int32_t parent_size{parent_entry.GetAdjustedWeight()};
    // Child spends parent output and pays a high fee, boosting the package.
    auto child_tx = ConstructTx(1 * COIN, COutPoint{parent_tx.GetHash(), 0});
    CAmount child_fee{10000};
    auto child_entry = entry.Fee(child_fee).FromTx(child_tx);
    int32_t child_size{child_entry.GetAdjustedWeight()};
    // Once child is added the two txs form a single chunk — fee rate is combined.
    FeeFrac expected_cpfp_rate{parent_fee + child_fee, parent_size + child_size};
    Add(parent_entry);
    Add(child_entry);
    Sync();
    // Two signals: one for parent, one for child.
    BOOST_REQUIRE_EQUAL(listener.updates.size(), 2U);
    // After the child is added the chunk merges parent+child
    const auto& cpfp_update = listener.updates[1];
    BOOST_CHECK(cpfp_update.cause == MemPoolUpdateCause::TRANSACTIONS);
    BOOST_REQUIRE_EQUAL(cpfp_update.old_chunks.size(), 1U);
    BOOST_CHECK(cpfp_update.old_chunks.contains(ExpectedChunkHash({parent_tx})));
    BOOST_REQUIRE_EQUAL(cpfp_update.new_chunks.size(), 1U);
    const auto& cpfp_chunk = cpfp_update.new_chunks[0];
    BOOST_CHECK_EQUAL(cpfp_chunk.m_chunk_hash, ExpectedChunkHash({parent_tx, child_tx}));
    BOOST_CHECK(cpfp_chunk.m_fee_rate == expected_cpfp_rate);
    BOOST_CHECK(!cpfp_chunk.m_fee_estimation_eligible);
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_RBFReplacement)
{
    COutPoint shared_input{Txid::FromUint256(det_rand.rand256()), 0};
    auto original_tx = ConstructTx();
    original_tx.vin[0].prevout = shared_input;
    CAmount original_fee{1000};
    auto original_entry = entry.Fee(original_fee).FromTx(original_tx);
    // Exercise the ChangeSet notification path with distinct conflicting transactions.
    // This test does not exercise full RBF admission policy.
    CAmount replacement_fee{5000};
    auto replacement_tx = original_tx;
    replacement_tx.vout[0].nValue -= replacement_fee - original_fee;
    BOOST_REQUIRE(original_tx.GetHash() != replacement_tx.GetHash());
    BOOST_REQUIRE(CTransaction(original_tx).GetWitnessHash() != CTransaction(replacement_tx).GetWitnessHash());
    BOOST_REQUIRE(ExpectedChunkHash({original_tx}) != ExpectedChunkHash({replacement_tx}));
    auto replacement_entry = entry.Fee(replacement_fee).FromTx(replacement_tx);
    FeeFrac expected_replacement_rate{replacement_fee, replacement_entry.GetAdjustedWeight()};
    Add(original_entry);
    ClearUpdates();
    {
        LOCK2(cs_main, mpool.cs);
        auto changeset = mpool.GetChangeSet();
        changeset->StageAddition(replacement_entry.GetSharedTx(), replacement_entry.GetFee(), replacement_entry.GetTime().count(),
                                 replacement_entry.GetHeight(), replacement_entry.GetSequence(), replacement_entry.GetSpendsCoinbase(),
                                 replacement_entry.GetSigOpCost(), replacement_entry.GetLockPoints());
        auto conflict_iter = mpool.GetIter(original_entry.GetSharedTx()->GetHash());
        BOOST_REQUIRE(conflict_iter.has_value());
        changeset->StageRemoval(conflict_iter.value());
        changeset->Apply();
    }
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::TRANSACTIONS);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({original_tx})));
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(update.new_chunks[0].m_chunk_hash, ExpectedChunkHash({replacement_tx}));
    BOOST_CHECK(update.new_chunks[0].m_fee_rate == expected_replacement_rate);
    BOOST_CHECK(!mpool.exists(original_tx.GetHash()));
    BOOST_CHECK(mpool.exists(replacement_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_ChunkHashDeterminism)
{
    auto tx = ConstructTx();
    const uint256 expected_hash = ExpectedChunkHash({tx});
    CAmount fee{1000};
    for (int round = 0; round < 2; ++round) {
        Add(entry.Fee(fee).FromTx(tx));
        ClearUpdates();
        const auto removed = BlockRemoval({MakeTransactionRef(tx)}, /*height=*/1);
        BOOST_REQUIRE_EQUAL(removed.size(), 1U);
        BOOST_CHECK_EQUAL(removed[0].info.m_tx->GetHash(), tx.GetHash());
        const auto update = TakeUpdate();
        BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 0U);
        BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
        BOOST_REQUIRE(update.observation_height.has_value());
        BOOST_CHECK(update.observation_height.value() == 1);
        BOOST_CHECK(update.cause == MemPoolUpdateCause::BLOCK);
        BOOST_CHECK(update.old_chunks.at(expected_hash) == MemPoolChunkEndReason::CONFIRMED);
    }
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_Expiry)
{
    auto old_tx = ConstructTx();
    auto fresh_tx = ConstructTx();
    CAmount fee{1000};
    const NodeSeconds now{std::chrono::seconds{1'700'000'000}};
    const auto old_time = now - std::chrono::hours(25);
    Add(entry.Fee(fee).Time(old_time).FromTx(old_tx));
    Add(entry.Fee(1000).Time(now).FromTx(fresh_tx));
    ClearUpdates();
    {
        LOCK2(cs_main, mpool.cs);
        BOOST_CHECK_EQUAL(mpool.Expire((now - std::chrono::seconds(1)).time_since_epoch()), 1U);
    }
    const auto update = TakeUpdate();
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REMOVAL);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({old_tx})));
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(!mpool.exists(old_tx.GetHash()));
    BOOST_CHECK(mpool.exists(fresh_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_SizeLimit)
{
    auto low_fee_tx = ConstructTx();
    auto high_fee_tx = ConstructTx();
    CAmount fee_low{1000};
    CAmount fee_high{9000};
    auto low_fee_entry = entry.Fee(fee_low).FromTx(low_fee_tx);
    Add(entry.Fee(fee_high).FromTx(high_fee_tx));
    Add(entry.Fee(fee_low).FromTx(low_fee_tx));
    ClearUpdates();
    // Require less memory than is currently used; the low-fee chunk is evicted.
    {
        LOCK2(cs_main, mpool.cs);
        mpool.TrimToSize(mpool.DynamicMemoryUsage() - low_fee_entry.DynamicMemoryUsage());
    }
    const auto update = TakeUpdate();
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REMOVAL);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({low_fee_tx})));
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(!mpool.exists(low_fee_tx.GetHash()));
    BOOST_CHECK(mpool.exists(high_fee_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_RemoveRecursive)
{
    auto parent_tx = ConstructTx();
    auto child_tx = ConstructTx(1 * COIN, COutPoint{parent_tx.GetHash(), 0});
    auto independent_tx = ConstructTx();
    const auto parent_entry = entry.Fee(100).FromTx(parent_tx);
    const auto child_entry = entry.Fee(10000).FromTx(child_tx);
    const auto independent_entry = entry.Fee(2000).FromTx(independent_tx);
    Add(parent_entry);
    Add(child_entry);
    Add(independent_entry);
    ClearUpdates();
    {
        LOCK(mpool.cs);
        // Removing the parent recursively must remove its child too.
        mpool.removeRecursive(CTransaction(parent_tx), MemPoolRemovalReason::REORG);
    }
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REMOVAL);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({parent_tx, child_tx})));
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(!mpool.exists(parent_tx.GetHash()));
    BOOST_CHECK(!mpool.exists(child_tx.GetHash()));
    BOOST_CHECK(mpool.exists(independent_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_Reorg)
{
    auto tx_to_invalidate = ConstructTx();
    auto valid_tx = ConstructTx();
    CAmount fee{1000};
    Add(entry.Fee(fee).FromTx(tx_to_invalidate));
    Add(entry.Fee(1000).FromTx(valid_tx));
    ClearUpdates();
    const Txid tx_to_invalidate_txid = tx_to_invalidate.GetHash();
    {
        LOCK2(cs_main, mpool.cs);
        auto& chainstate = m_node.chainman->ActiveChainstate();
        mpool.removeForReorg(chainstate.m_chain, [&](CTxMemPool::txiter it)
                                                     EXCLUSIVE_LOCKS_REQUIRED(mpool.cs, ::cs_main) {
                                                         AssertLockHeld(mpool.cs);
                                                         AssertLockHeld(::cs_main);
                                                         return it->GetTx().GetHash() == tx_to_invalidate_txid;
                                                     });
    }
    const auto update = TakeUpdate();
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({tx_to_invalidate})));
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REORG);
    BOOST_CHECK(!mpool.exists(tx_to_invalidate.GetHash()));
    BOOST_CHECK(mpool.exists(valid_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_ReorgDiscardsBlockEvidence)
{
    const auto tx = ConstructTx();
    auto conflict = tx;
    conflict.vout[0].nValue -= 1;
    AddWithContext(entry.Fee(1000).FromTx(tx), {100, true, false});
    {
        LOCK2(cs_main, mpool.cs);
        mpool.BeginChunkReorg(100);
        mpool.removeForBlock({MakeTransactionRef(conflict)}, MemPoolObservationContext{101, true, false});
        mpool.EndChunkReorg({101, true, false});
        // A second reorg disconnects the conflicting block before any ordinary
        // block notification can consume the first reorg's evidence.
        mpool.BeginChunkReorg(101);
        mpool.EndChunkReorg({100, true, false});
    }
    BOOST_CHECK(!mpool.exists(tx.GetHash()));
    // The transaction is valid again and relayed normally. Its new observation
    // has the same membership hash but must not inherit the old conflict.
    AddWithContext(entry.Fee(1000).FromTx(tx), {100, true, false});
    ClearUpdates();
    BlockRemoval({MakeTransactionRef(tx)}, 101);
    const auto update = TakeUpdate();
    const auto hash = ExpectedChunkHash({tx});
    BOOST_CHECK(update.cause == MemPoolUpdateCause::BLOCK);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_REQUIRE_EQUAL(ConfirmedCount(update), 1U);
    BOOST_REQUIRE(update.old_chunks.contains(hash));
    BOOST_CHECK(update.old_chunks.at(hash) == MemPoolChunkEndReason::CONFIRMED);
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_ReorgDiscardsBlockEvidenceBeforeTrimming)
{
    const auto tx = ConstructTx();
    const auto survivor = ConstructTx();
    auto conflict = tx;
    conflict.vout[0].nValue -= 1;
    bilingual_str error;
    CTxMemPool reference{mpool.m_opts, error};
    BOOST_REQUIRE(error.empty());
    // Identical histories make the ordinary block removal a portable memory
    // budget for the same surviving mempool after reorg reconstruction.
    for (auto* pool : {&reference, &mpool}) {
        LOCK2(cs_main, pool->cs);
        TryAddToMempool(*pool, entry.Fee(1000).FromTx(tx));
        TryAddToMempool(*pool, entry.Fee(2000).FromTx(survivor));
    }
    {
        LOCK2(cs_main, reference.cs);
        reference.removeForBlock({MakeTransactionRef(conflict)}, MemPoolObservationContext{101, true, false});
    }
    BOOST_REQUIRE_EQUAL(reference.size(), 1U);
    const auto budget = reference.DynamicMemoryUsage();
    {
        LOCK2(cs_main, mpool.cs);
        mpool.BeginChunkReorg(100);
        mpool.removeForBlock({MakeTransactionRef(conflict)}, MemPoolObservationContext{101, true, false});
        mpool.EndChunkReorg({101, true, false});
        BOOST_REQUIRE_EQUAL(mpool.size(), 1U);
        BOOST_CHECK_EQUAL(mpool.DynamicMemoryUsage(), budget);
        mpool.TrimToSize(budget);
        BOOST_CHECK(mpool.exists(survivor.GetHash()));
    }
    Sync();
}

// Restoring the missing parent merges clusters beyond the limit and evicts the low-fee tail.
BOOST_AUTO_TEST_CASE(MempoolUpdated_UpdateTransactionsFromBlock)
{
    const int chain_len{static_cast<int>(mpool.m_opts.limits.cluster_count + 1)};
    std::vector<CMutableTransaction> chain;
    chain.reserve(chain_len);
    chain.push_back(ConstructTx()); // chain[0] — the re-added parent
    for (int i = 1; i < chain_len; ++i) {
        chain.push_back(ConstructTx(1 * COIN, COutPoint{chain[i - 1].GetHash(), 0}));
    }
    for (int i = 1; i < chain_len; ++i) {
        Add(entry.Fee(i == chain_len - 1 ? 100 : 1000).FromTx(chain[i]));
    }
    Add(entry.Fee(1000).FromTx(chain[0]));
    // Verify the two clusters are independent before UpdateTransactionsFromBlock.
    BOOST_CHECK_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(chain[0].GetHash()).size()), 1);
    BOOST_CHECK_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(chain[1].GetHash()).size()), chain_len - 1);
    ClearUpdates();
    {
        LOCK2(cs_main, mpool.cs);
        mpool.UpdateTransactionsFromBlock({chain[0].GetHash()});
    }
    const auto update = TakeUpdate();
    // Both clusters are now merged (minus the evicted tail tx).
    BOOST_CHECK_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(chain[0].GetHash()).size()), chain_len - 1);
    BOOST_CHECK_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(chain[1].GetHash()).size()), chain_len - 1);
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REORG);
    // old_chunks: the two pre-dependency MAIN clusters, including the low-fee tail tx.
    BOOST_REQUIRE(!update.old_chunks.empty());
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({chain.back()})));
    // new_chunks: the merged cluster after eviction — excludes the low-fee tail tx.
    BOOST_REQUIRE(!update.new_chunks.empty());
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), update.old_chunks.size() - 1);
    BOOST_CHECK(!mpool.exists(chain.back().GetHash()));
    // All other txs must still be present.
    for (int i = 0; i < chain_len - 1; ++i) {
        BOOST_CHECK(mpool.exists(chain[i].GetHash()));
    }
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_UnchangedChunk)
{
    auto parent_tx = ConstructTx();
    auto child_tx = ConstructTx(1 * COIN, COutPoint{parent_tx.GetHash(), 0});
    const auto parent_entry = entry.Fee(10000).FromTx(parent_tx);
    const auto child_entry = entry.Fee(100).FromTx(child_tx);
    const FeeFrac parent_rate{10000, parent_entry.GetAdjustedWeight()};
    Add(parent_entry);
    Add(child_entry);
    ClearUpdates();
    {
        LOCK(mpool.cs);
        mpool.removeRecursive(CTransaction(child_tx), MemPoolRemovalReason::REORG);
    }
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REMOVAL);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 2U);
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 1U);
    // The unchanged parent appears in both sets and keeps its observation age.
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({parent_tx})));
    BOOST_CHECK_EQUAL(update.new_chunks[0].m_chunk_hash, ExpectedChunkHash({parent_tx}));
    BOOST_CHECK(update.new_chunks[0].m_fee_rate == parent_rate);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({child_tx})));
    BOOST_CHECK(mpool.exists(parent_tx.GetHash()));
    BOOST_CHECK(!mpool.exists(child_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_DependencyConnectionWithoutEviction)
{
    auto parent_tx = ConstructTx();
    auto child_tx = ConstructTx(1 * COIN, COutPoint{parent_tx.GetHash(), 0});
    const auto parent_entry = entry.Fee(100).FromTx(parent_tx);
    const auto child_entry = entry.Fee(10000).FromTx(child_tx);
    const FeeFrac combined_rate{10100, parent_entry.GetAdjustedWeight() + child_entry.GetAdjustedWeight()};
    {
        LOCK2(cs_main, mpool.cs);
        // Add the child while the parent is absent, then restore the parent.
        TryAddToMempool(mpool, child_entry);
        TryAddToMempool(mpool, parent_entry);
    }
    BOOST_REQUIRE_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(parent_tx.GetHash()).size()), 1U);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(child_tx.GetHash()).size()), 1U);
    ClearUpdates();
    {
        LOCK2(cs_main, mpool.cs);
        mpool.UpdateTransactionsFromBlock({parent_tx.GetHash()});
    }
    const auto update = TakeUpdate();
    // Dependency restoration is a reorg transition even when no eviction occurs.
    BOOST_CHECK(update.cause == MemPoolUpdateCause::REORG);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 2U);
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 1U);
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({child_tx})));
    BOOST_CHECK(update.old_chunks.contains(ExpectedChunkHash({parent_tx})));
    BOOST_CHECK_EQUAL(update.new_chunks[0].m_chunk_hash, ExpectedChunkHash({parent_tx, child_tx}));
    BOOST_CHECK(update.new_chunks[0].m_fee_rate == combined_rate);
    BOOST_CHECK_EQUAL(WITH_LOCK(mpool.cs, return mpool.GetCluster(parent_tx.GetHash()).size()), 2U);
    BOOST_CHECK(mpool.exists(parent_tx.GetHash()));
    BOOST_CHECK(mpool.exists(child_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_ObservationContext)
{
    auto parent_tx = ConstructTx();
    auto child_tx = ConstructTx(1 * COIN, COutPoint{parent_tx.GetHash(), 0});
    const auto parent_entry = entry.Fee(100).FromTx(parent_tx);
    const auto child_entry = entry.Fee(10000).FromTx(child_tx);
    const FeeFrac parent_rate{100, parent_entry.GetAdjustedWeight()};
    const FeeFrac combined_rate{
        10100, parent_entry.GetAdjustedWeight() + child_entry.GetAdjustedWeight()};
    const auto parent_hash = ExpectedChunkHash({parent_tx});
    const auto combined_hash = ExpectedChunkHash({parent_tx, child_tx});

    AddWithContext(parent_entry, MemPoolObservationContext{100, true, false});
    const auto parent_update = TakeUpdate();
    BOOST_CHECK(parent_update.cause == MemPoolUpdateCause::TRANSACTIONS);
    BOOST_REQUIRE(parent_update.observation_height.has_value());
    BOOST_CHECK_EQUAL(parent_update.observation_height.value(), 100U);
    BOOST_CHECK(parent_update.chainstate_is_current);
    BOOST_CHECK(!parent_update.reset_observations);
    BOOST_CHECK(ConfirmedCount(parent_update) == 0);
    BOOST_CHECK(parent_update.old_chunks.empty());
    BOOST_REQUIRE_EQUAL(parent_update.new_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(parent_update.new_chunks[0].m_chunk_hash, parent_hash);
    BOOST_CHECK(parent_update.new_chunks[0].m_fee_rate == parent_rate);
    BOOST_CHECK(parent_update.new_chunks[0].m_fee_estimation_eligible);
    const auto parent_sequence = parent_update.sequence;
    BOOST_CHECK_GT(parent_sequence, 0U);

    // The combined configuration first appears at height 103, not at the
    // parent's earlier observation height of 100.
    AddWithContext(child_entry, MemPoolObservationContext{103, true, false});
    const auto child_update = TakeUpdate();
    BOOST_CHECK(child_update.cause == MemPoolUpdateCause::TRANSACTIONS);
    BOOST_REQUIRE(child_update.observation_height.has_value());
    BOOST_CHECK_EQUAL(child_update.observation_height.value(), 103U);
    BOOST_CHECK(child_update.chainstate_is_current);
    BOOST_CHECK(ConfirmedCount(child_update) == 0);
    BOOST_REQUIRE_EQUAL(child_update.old_chunks.size(), 1U);
    BOOST_CHECK(child_update.old_chunks.contains(parent_hash));
    BOOST_REQUIRE_EQUAL(child_update.new_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(child_update.new_chunks[0].m_chunk_hash, combined_hash);
    BOOST_CHECK(child_update.new_chunks[0].m_fee_rate == combined_rate);
    BOOST_CHECK(child_update.new_chunks[0].m_fee_estimation_eligible);
    const auto child_sequence = child_update.sequence;
    BOOST_CHECK_GT(child_sequence, parent_sequence);

    const auto removed = BlockRemoval(
        {MakeTransactionRef(parent_tx), MakeTransactionRef(child_tx)}, /*height=*/104);
    BOOST_REQUIRE_EQUAL(removed.size(), 2U);
    const auto block_update = TakeUpdate();
    BOOST_CHECK(block_update.cause == MemPoolUpdateCause::BLOCK);
    BOOST_REQUIRE(block_update.observation_height.has_value());
    BOOST_CHECK_EQUAL(block_update.observation_height.value(), 104U);
    BOOST_CHECK(block_update.chainstate_is_current);
    BOOST_REQUIRE_EQUAL(block_update.old_chunks.size(), 1U);
    BOOST_CHECK(block_update.old_chunks.contains(combined_hash));
    BOOST_CHECK(block_update.new_chunks.empty());
    BOOST_REQUIRE_EQUAL(ConfirmedCount(block_update), 1U);
    BOOST_CHECK(block_update.old_chunks.at(combined_hash) == MemPoolChunkEndReason::CONFIRMED);
    BOOST_CHECK_GT(block_update.sequence, child_sequence);
    BOOST_CHECK(!mpool.exists(parent_tx.GetHash()));
    BOOST_CHECK(!mpool.exists(child_tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_EmptyBlock)
{
    const auto removed = BlockRemoval({}, /*height=*/105);
    BOOST_CHECK(removed.empty());
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::BLOCK);
    BOOST_REQUIRE(update.observation_height.has_value());
    BOOST_CHECK_EQUAL(update.observation_height.value(), 105U);
    BOOST_CHECK(update.chainstate_is_current);
    BOOST_CHECK(!update.reset_observations);
    BOOST_CHECK(update.old_chunks.empty());
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(ConfirmedCount(update) == 0);
    BOOST_CHECK_GT(update.sequence, 0U);
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_EstimatorManagerRouting)
{
    auto manager = std::make_shared<FeeRateEstimatorManager>(fs::path{}, false, fs::path{}, mpool, *m_node.chainman);
    m_node.validation_signals->RegisterSharedValidationInterface(manager);
    const auto counts = [&] {
        EstimationResult result;
        manager->BlockPolicyEstimateRawFee(1, .95, FeeEstimateHorizon::SHORT_HALFLIFE, &result);
        return result;
    };

    const auto parent = MakeTransactionRef(ConstructTx());
    const auto child = MakeTransactionRef(ConstructTx(COIN, COutPoint{parent->GetHash(), 0}));
    {
        LOCK2(cs_main, mpool.cs);
        auto changeset = mpool.GetChangeSet();
        // Admit both members together, producing one CPFP chunk observation.
        changeset->StageAddition(parent, 100, 0, 100, 0, false, 0, LockPoints{});
        changeset->StageAddition(child, 9900, 0, 100, 0, false, 0, LockPoints{});
        BOOST_REQUIRE(changeset->CheckMemPoolPolicyLimits());
        changeset->Apply(MemPoolObservationContext{100, true, false});
    }
    Sync();
    BOOST_CHECK_EQUAL(counts().active_observations, 1U);
    auto coinbase = ConstructTx();
    coinbase.vin[0].prevout.SetNull();
    auto block = std::make_shared<CBlock>();
    block->vtx = {MakeTransactionRef(coinbase), parent, child};
    const auto removed = BlockRemoval(block->vtx, 101);
    BOOST_REQUIRE_EQUAL(removed.size(), 2U);
    Sync();
    const auto confirmed = counts();
    BOOST_CHECK_EQUAL(confirmed.active_observations, 0U);
    BOOST_CHECK_EQUAL(confirmed.all.success, 1);
    BOOST_CHECK_EQUAL(confirmed.all.Total(), 1);
    BOOST_CHECK(manager->MempoolPolicyEstimatorBlocksStats().empty());

    // The older signal carries two transactions to the mempool-policy estimator,
    // but must not add observations or resolve the block-policy chunk twice.
    m_node.validation_signals->MempoolTransactionsRemovedForBlock(block, removed, 101);
    Sync();
    const auto after_removed = counts();
    BOOST_CHECK_EQUAL(after_removed.all.success, confirmed.all.success);
    BOOST_CHECK_EQUAL(after_removed.all.Total(), confirmed.all.Total());
    BOOST_CHECK(after_removed.endings == confirmed.endings);
    auto stats = manager->MempoolPolicyEstimatorBlocksStats();
    BOOST_REQUIRE_EQUAL(stats.size(), 1U);
    BOOST_CHECK_EQUAL(stats.back().m_height, 101U);
    const auto weight = GetTransactionWeight(*parent) + GetTransactionWeight(*child);
    BOOST_CHECK_EQUAL(stats.back().m_removed_block_txs_weight, weight);
    BOOST_CHECK_EQUAL(stats.back().m_block_weight, weight);

    // With no local transactions mined, the chunk stream still advances the
    // block-policy clock. The older signal must not apply a second decay.
    auto empty_block = std::make_shared<CBlock>();
    empty_block->vtx = {MakeTransactionRef(coinbase)};
    BlockRemoval(empty_block->vtx, 102);
    Sync();
    const auto after_empty = counts();
    BOOST_CHECK_CLOSE(after_empty.all.success, confirmed.all.success * confirmed.decay, 1e-10);
    BOOST_CHECK(after_empty.endings == confirmed.endings);
    m_node.validation_signals->MempoolTransactionsRemovedForBlock(empty_block, {}, 102);
    Sync();
    const auto after_empty_removed = counts();
    BOOST_CHECK_EQUAL(after_empty_removed.all.success, after_empty.all.success);
    BOOST_CHECK_EQUAL(after_empty_removed.all.Total(), after_empty.all.Total());
    BOOST_CHECK(after_empty_removed.endings == after_empty.endings);
    stats = manager->MempoolPolicyEstimatorBlocksStats();
    BOOST_REQUIRE_EQUAL(stats.size(), 2U);
    BOOST_CHECK_EQUAL(stats.back().m_height, 102U);
    BOOST_CHECK_EQUAL(stats.back().m_removed_block_txs_weight, 0U);
    BOOST_CHECK_EQUAL(stats.back().m_block_weight, 0U);
    m_node.validation_signals->UnregisterSharedValidationInterface(manager);
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_Prioritisation)
{
    auto tx = ConstructTx();
    const CAmount fee{1000};
    const CAmount delta{2000};
    const auto tx_entry = entry.Fee(fee).FromTx(tx);
    const FeeFrac prioritised_rate{fee + delta, tx_entry.GetAdjustedWeight()};
    const auto expected_hash = ExpectedChunkHash({tx});

    AddWithContext(tx_entry, MemPoolObservationContext{100, true, false});
    const auto initial = TakeUpdate();
    BOOST_REQUIRE_EQUAL(initial.new_chunks.size(), 1U);
    BOOST_CHECK(initial.new_chunks[0].m_fee_estimation_eligible);
    {
        LOCK2(cs_main, mpool.cs);
        mpool.PrioritiseTransaction(tx.GetHash(), delta);
    }
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::PRIORITISATION);
    BOOST_REQUIRE(update.observation_height.has_value());
    BOOST_CHECK_EQUAL(update.observation_height.value(), 100U);
    // Prioritisation retains the known height but supplies no fresh validation context.
    BOOST_CHECK(!update.chainstate_is_current);
    BOOST_CHECK(ConfirmedCount(update) == 0);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 1U);
    // Membership stays the same; its fee/weight and eligibility change.
    BOOST_CHECK(update.old_chunks.contains(expected_hash));
    BOOST_CHECK_EQUAL(update.new_chunks[0].m_chunk_hash, expected_hash);
    BOOST_CHECK(update.new_chunks[0].m_fee_rate == prioritised_rate);
    BOOST_CHECK(!update.new_chunks[0].m_fee_estimation_eligible);
    BOOST_CHECK_GT(update.sequence, initial.sequence);
    BOOST_CHECK(mpool.exists(tx.GetHash()));
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_MatchRequiresEconomicsAndWitnesses)
{
    for (int mismatch{0}; mismatch < 3; ++mismatch) {
        auto tx = ConstructTx();
        tx.vin[0].scriptWitness.stack = {{1}};
        const auto original = entry.Fee(1000).FromTx(tx);
        AddWithContext(original, {100, true, false});
        ClearUpdates();
        FeePerWeight fee{1000, original.GetAdjustedWeight()};
        if (mismatch == 0) ++fee.fee;
        if (mismatch == 1) ++fee.size;
        if (mismatch == 2) tx.vin[0].scriptWitness.stack = {{2}};
        BlockRemoval({MakeTransactionRef(tx)}, 101, {fee});
        const auto update = TakeUpdate();
        BOOST_CHECK(ConfirmedCount(update) == 0);
        BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
        BOOST_CHECK(update.old_chunks.at(update.old_chunks.begin()->first) == MemPoolChunkEndReason::BLOCK_CHANGED);
    }
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_ReconstructedSponsorDoesNotMatchAncestors)
{
    const auto parent = ConstructTx();
    const auto child = ConstructTx(90'000, COutPoint{parent.GetHash(), 0});
    const auto sponsor = ConstructTx(80'000, COutPoint{child.GetHash(), 0});
    const auto independent = ConstructTx();
    AddWithContext(entry.Fee(100).FromTx(parent), {100, true, false});
    AddWithContext(entry.Fee(100).FromTx(child), {100, true, false});
    AddWithContext(entry.Fee(1000).FromTx(independent), {100, true, false});
    ClearUpdates();
    BlockRemoval({MakeTransactionRef(parent), MakeTransactionRef(child), MakeTransactionRef(sponsor), MakeTransactionRef(independent)}, 101,
                 {{100, entry.FromTx(parent).GetAdjustedWeight()}, {100, entry.FromTx(child).GetAdjustedWeight()},
                  {10000, entry.FromTx(sponsor).GetAdjustedWeight()}, {1000, entry.FromTx(independent).GetAdjustedWeight()}});
    Sync();
    const auto block = std::ranges::find_if(listener.updates, [](const auto& update) { return update.cause == MemPoolUpdateCause::BLOCK; });
    BOOST_REQUIRE(block != listener.updates.end());
    const auto independent_hash = ExpectedChunkHash({independent});
    BOOST_REQUIRE_EQUAL(ConfirmedCount(*block), 1U);
    BOOST_CHECK(block->old_chunks.at(independent_hash) == MemPoolChunkEndReason::CONFIRMED);
    for (const auto& [hash, outcome] : block->old_chunks) {
        BOOST_CHECK(outcome == (hash == independent_hash ? MemPoolChunkEndReason::CONFIRMED : MemPoolChunkEndReason::BLOCK_CHANGED));
    }
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_LocalDeltaExcludesSeparateChildChunk)
{
    const auto parent = ConstructTx();
    const auto child = ConstructTx(90'000, COutPoint{parent.GetHash(), 0});
    AddWithContext(entry.Fee(100).FromTx(parent), {100, true, false});
    mpool.PrioritiseTransaction(parent.GetHash(), 100'000);
    ClearUpdates();
    AddWithContext(entry.Fee(9900).FromTx(child), {100, true, false});
    Sync();
    BOOST_REQUIRE(!listener.updates.empty());
    const auto& update = listener.updates.back();
    BOOST_REQUIRE_EQUAL(update.new_chunks.size(), 2U);
    for (const auto& chunk : update.new_chunks) BOOST_CHECK(!chunk.m_fee_estimation_eligible);
    ClearUpdates();
    BlockRemoval({MakeTransactionRef(parent)}, 101);
    Sync();
    bool eligible_child{false};
    for (const auto& u : listener.updates) for (const auto& chunk : u.new_chunks) {
        if (chunk.m_chunk_hash == ExpectedChunkHash({child})) eligible_child |= chunk.m_fee_estimation_eligible;
    }
    BOOST_CHECK(eligible_child);
}

BOOST_AUTO_TEST_CASE(MempoolUpdated_UnmatchedBlockRemovalsAreUnknown)
{
    const auto parent = ConstructTx();
    const auto child = ConstructTx(90'000, COutPoint{parent.GetHash(), 0});
    const auto child_entry = entry.Fee(9900).FromTx(child);
    AddWithContext(entry.Fee(100).FromTx(parent), {100, true, false});
    AddWithContext(child_entry, {100, true, false});
    ClearUpdates();
    const auto removed = BlockRemoval({MakeTransactionRef(parent)}, 101);
    BOOST_REQUIRE_EQUAL(removed.size(), 1U);
    BOOST_CHECK_EQUAL(removed[0].info.m_tx->GetHash(), parent.GetHash());
    const auto partial = TakeUpdate();
    BOOST_CHECK(partial.cause == MemPoolUpdateCause::BLOCK);
    BOOST_REQUIRE_EQUAL(partial.old_chunks.size(), 1U);
    BOOST_CHECK(partial.old_chunks.at(ExpectedChunkHash({parent, child})) == MemPoolChunkEndReason::BLOCK_CHANGED);
    BOOST_REQUIRE_EQUAL(partial.new_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(partial.new_chunks[0].m_chunk_hash, ExpectedChunkHash({child}));
    BOOST_CHECK(partial.new_chunks[0].m_fee_rate == FeeFrac(9900, child_entry.GetAdjustedWeight()));
    BOOST_CHECK(!mpool.exists(parent.GetHash()));
    BOOST_CHECK(mpool.exists(child.GetHash()));

    // A conflicting block removes the survivor before resolving deadlines,
    // even though no local transaction is mined.
    auto conflict = child;
    conflict.vout[0].nValue -= 1;
    BOOST_CHECK(BlockRemoval({MakeTransactionRef(conflict)}, 102).empty());
    const auto update = TakeUpdate();
    BOOST_CHECK(update.cause == MemPoolUpdateCause::BLOCK);
    BOOST_REQUIRE_EQUAL(update.old_chunks.size(), 1U);
    BOOST_CHECK(update.old_chunks.at(ExpectedChunkHash({child})) == MemPoolChunkEndReason::BLOCK_CHANGED);
    BOOST_CHECK(update.new_chunks.empty());
    BOOST_CHECK(!mpool.exists(child.GetHash()));
}

BOOST_AUTO_TEST_SUITE_END()
