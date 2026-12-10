// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/fees/block_policy_estimator.h>
#include <policy/fees/estimator_args.h>
#include <policy/policy.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/time.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <map>

BOOST_FIXTURE_TEST_SUITE(blockpolicyestimator_tests, ChainTestingSetup)

BOOST_AUTO_TEST_CASE(BlockPolicyEstimates)
{
    CBlockPolicyEstimator feeEst{BlockPolicyFeeEstPath(*m_node.args), DEFAULT_ACCEPT_STALE_FEE_ESTIMATES};
    TestMemPoolEntryHelper entry;
    CAmount basefee(2000);
    CAmount deltaFee(100);
    std::vector<CAmount> feeV;
    feeV.reserve(10);

    // Populate vectors of increasing fees
    for (int j = 0; j < 10; j++) {
        feeV.push_back(basefee * (j+1));
    }

    // Store the hashes of transactions that have been
    // added to the mempool by their associate fee
    // mempool_txs[j] is populated with transactions either of
    // fee = basefee * (j+1)
    std::list<CTxMemPoolEntry> mempool_txs[10];

    // Create a transaction template
    CScript garbage;
    for (unsigned int i = 0; i < 128; i++)
        garbage.push_back('X');
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = garbage;
    tx.vout.resize(1);
    tx.vout[0].nValue=0LL;
    CFeeRate baseRate(basefee, GetVirtualTransactionSize(CTransaction(tx)));

    // Create a fake block
    std::vector<RemovedMempoolTransactionInfo> block_txs;
    int blocknum = 0;

    // Loop through 200 blocks
    // At a decay .9952 and 4 fee transactions per block
    // This makes the tx count about 2.5 per bucket, well above the 0.1 threshold
    while (blocknum < 200) {
        for (int j = 0; j < 10; j++) { // For each fee
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k; // make transaction unique
                // Simulate the tx being added to the mempool by calling processTransaction(tx_info)
                mempool_txs[j].emplace_back(entry.Fee(feeV[j]).Time(Now<NodeSeconds>()).Height(blocknum).FromTx(tx));
                const int64_t virtual_size = GetVirtualTransactionSize(*MakeTransactionRef(tx));
                const NewMempoolTransactionInfo tx_info{NewMempoolTransactionInfo(MakeTransactionRef(tx),
                                                                                  feeV[j],
                                                                                  virtual_size,
                                                                                  entry.nHeight,
                                                                                  /*mempool_limit_bypassed=*/false,
                                                                                  /*submitted_in_package=*/false,
                                                                                  /*chainstate_is_current=*/true,
                                                                                  /*has_no_mempool_parents=*/true)};
                feeEst.processTransaction(tx_info);
            }
        }
        //Create blocks where higher fee txs are included more often
        for (int h = 0; h <= blocknum%10; h++) {
            // 10/10 blocks add highest fee transactions
            // 9/10 blocks add 2nd highest and so on until ...
            // 1/10 blocks add lowest fee transactions
            while (mempool_txs[9 - h].size()) {
                auto& tx_entry = mempool_txs[9 - h].back();
                block_txs.emplace_back(tx_entry);
                mempool_txs[9 - h].pop_back();
            }
        }

        feeEst.processBlock(block_txs, ++blocknum);
        block_txs.clear();
        // Check after just a few txs that combining buckets works as expected
        if (blocknum == 3) {
            // At this point we should need to combine 3 buckets to get enough data points
            // So estimateFee(1) should fail and estimateFee(2) should return somewhere around
            // 9*baserate.  estimateFee(2) %'s are 100,100,90 = average 97%
            BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
            BOOST_CHECK(feeEst.estimateFee(2).GetFeePerK() < 9*baseRate.GetFeePerK() + deltaFee);
            BOOST_CHECK(feeEst.estimateFee(2).GetFeePerK() > 9*baseRate.GetFeePerK() - deltaFee);
        }
    }

    // A looser target cannot raise a quote; conservative quotes keep an economical floor.
    CAmount previous_economical{MAX_MONEY}, previous_conservative{MAX_MONEY};
    for (int target = 2; target <= 48; ++target) {
        const auto economical = feeEst.estimateSmartFee(target, nullptr, false).GetFeePerK();
        const auto conservative = feeEst.estimateSmartFee(target, nullptr, true).GetFeePerK();
        BOOST_CHECK_GT(economical, 0);
        BOOST_CHECK_LE(economical, previous_economical);
        BOOST_CHECK_GE(conservative, economical);
        BOOST_CHECK_LE(conservative, previous_conservative);
        previous_economical = economical;
        previous_conservative = conservative;
    }

    std::vector<CAmount> origFeeEst;
    // Highest feerate is 10*baseRate and gets in all blocks,
    // second highest feerate is 9*baseRate and gets in 9/10 blocks = 90%,
    // third highest feerate is 8*base rate, and gets in 8/10 blocks = 80%,
    // so estimateFee(1) would return 10*baseRate but is hardcoded to return failure
    // Second highest feerate has 100% chance of being included by 2 blocks,
    // so estimateFee(2) should return 9*baseRate etc...
    for (int i = 1; i < 10;i++) {
        origFeeEst.push_back(feeEst.estimateFee(i).GetFeePerK());
        if (i > 2) { // Fee estimates should be monotonically decreasing
            BOOST_CHECK(origFeeEst[i-1] <= origFeeEst[i-2]);
        }
        int mult = 11-i;
        if (i % 2 == 0) { //At scale 2, test logic is only correct for even targets
            BOOST_CHECK(origFeeEst[i-1] < mult*baseRate.GetFeePerK() + deltaFee);
            BOOST_CHECK(origFeeEst[i-1] > mult*baseRate.GetFeePerK() - deltaFee);
        }
    }
    // Fill out rest of the original estimates
    for (int i = 10; i <= 48; i++) {
        origFeeEst.push_back(feeEst.estimateFee(i).GetFeePerK());
    }

    // Mine 50 more blocks with no transactions happening, estimates shouldn't change
    // We haven't decayed the moving average enough so we still have enough data points in every bucket
    while (blocknum < 250) {
        feeEst.processBlock(block_txs, ++blocknum);
    }

    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() < origFeeEst[i-1] + deltaFee);
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }


    // Mine 15 more blocks with lots of transactions happening and not getting mined
    // Estimates should go up
    while (blocknum < 265) {
        for (int j = 0; j < 10; j++) { // For each fee multiple
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k;
                // Simulate the tx being added to the mempool by calling processTransaction(tx_info)
                mempool_txs[j].emplace_back(entry.Fee(feeV[j]).Time(Now<NodeSeconds>()).Height(blocknum).FromTx(tx));
                const int64_t virtual_size = GetVirtualTransactionSize(*MakeTransactionRef(tx));
                const NewMempoolTransactionInfo tx_info{NewMempoolTransactionInfo(MakeTransactionRef(tx),
                                                                                  feeV[j],
                                                                                  virtual_size,
                                                                                  entry.nHeight,
                                                                                  /*mempool_limit_bypassed=*/false,
                                                                                  /*submitted_in_package=*/false,
                                                                                  /*chainstate_is_current=*/true,
                                                                                  /*has_no_mempool_parents=*/true)};
                feeEst.processTransaction(tx_info);
            }
        }
        feeEst.processBlock(block_txs, ++blocknum);
    }

    for (int i = 1; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i) == CFeeRate(0) || feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }

    // Mine all those transactions
    // Estimates should still not be below original
    for (int j = 0; j < 10; j++) {
        while (mempool_txs[j].size()) {
            auto& tx_entry = mempool_txs[j].back();
            block_txs.emplace_back(tx_entry);
            mempool_txs[j].pop_back();
        }
    }

    feeEst.processBlock(block_txs, ++blocknum);
    block_txs.clear();

    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i) == CFeeRate(0) || feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }

    // Mine 400 more blocks where everything is mined every block
    // Estimates should be below original estimates
    while (blocknum < 665) {
        for (int j = 0; j < 10; j++) { // For each fee multiple
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k;
                // These txs are mined in the same block, so there is no need to
                // retain them in mempool_txs; use a local entry to build block_txs.
                const CTxMemPoolEntry tx_entry{entry.Fee(feeV[j]).Time(Now<NodeSeconds>()).Height(blocknum).FromTx(tx)};
                const int64_t virtual_size = GetVirtualTransactionSize(*MakeTransactionRef(tx));
                const NewMempoolTransactionInfo tx_info{NewMempoolTransactionInfo(MakeTransactionRef(tx),
                                                                                  feeV[j],
                                                                                  virtual_size,
                                                                                  entry.nHeight,
                                                                                  /*mempool_limit_bypassed=*/false,
                                                                                  /*submitted_in_package=*/false,
                                                                                  /*chainstate_is_current=*/true,
                                                                                  /*has_no_mempool_parents=*/true)};

                feeEst.processTransaction(tx_info);
                block_txs.emplace_back(tx_entry);
            }
        }

        feeEst.processBlock(block_txs, ++blocknum);
        block_txs.clear();
    }
    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 9; i++) { // At 9, the original estimate was already at the bottom (b/c scale = 2)
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() < origFeeEst[i-1] - deltaFee);
    }
}

namespace {
struct ChunkStatsFixture {
    const std::vector<double> buckets{1000, 2000, 1e99};
    ChunkConfirmStats stats{buckets, /*periods=*/4, /*decay=*/0.5, /*scale=*/1};

    ChunkConfirmStats::Result At(unsigned int target) const
    {
        ChunkConfirmStats::Result result;
        stats.EstimateMedianVal(target, /*sufficient=*/0.01, /*threshold=*/0.95, &result);
        return result;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(chunk_statistics, ChunkStatsFixture)

BOOST_AUTO_TEST_CASE(confirmations_enter_immediately_other_outcomes_at_deadlines)
{
    const auto bucket = stats.NewChunk(100, 1000);
    stats.NewChunk(100, 1000);
    stats.NewChunk(100, 1000);
    stats.EndChunk(100, 101, bucket, 1000, MemPoolChunkEndReason::CONFIRMED);
    stats.EndChunk(100, 101, bucket, 1000, MemPoolChunkEndReason::EXPIRY);
    BOOST_CHECK_EQUAL(At(1).all.success, 1);
    BOOST_CHECK_EQUAL(At(2).all.success, 1);
    BOOST_CHECK_EQUAL(At(4).all.success, 1);
    BOOST_CHECK(stats.Mature(100, 101));
    const auto first = At(1).all;
    BOOST_CHECK_EQUAL(first.success, 1);
    BOOST_CHECK_EQUAL(first.failure, 1);
    BOOST_CHECK_EQUAL(first.Unknown(), 1);
    BOOST_CHECK_CLOSE_FRACTION(first.Lower(), 1.0 / 3, 1e-12);
    BOOST_CHECK_CLOSE_FRACTION(first.Upper(), 2.0 / 3, 1e-12);
    BOOST_CHECK_EQUAL(At(2).all.Total(), 1);

    // A later confirmation changes target two, but not the established miss at one.
    stats.UpdateMovingAverages(1);
    stats.EndChunk(100, 102, bucket, 1000, MemPoolChunkEndReason::CONFIRMED);
    BOOST_CHECK(!stats.Mature(101, 102));
    BOOST_CHECK_EQUAL(At(1).all.failure, 0.5);
    BOOST_CHECK_EQUAL(At(1).all.success, 0.5);
    BOOST_CHECK_EQUAL(At(2).all.success, 1.5);
    BOOST_CHECK_EQUAL(At(2).all.failure, 0);
    BOOST_CHECK_EQUAL(At(2).all.Unknown(), 1);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(2, 0.01, 0.95, nullptr), 1000);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(1, 0.01, 0.95, nullptr), -1);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(1, 0.01, 0.50, nullptr), 1000);
}

BOOST_AUTO_TEST_CASE(unknown_endings_do_not_change_known_outcome_fees)
{
    const auto bucket = stats.NewChunk(100, 900);
    BOOST_REQUIRE_EQUAL(stats.NewChunk(100, 1000), bucket);
    BOOST_REQUIRE_EQUAL(stats.NewChunk(100, 600), bucket);
    stats.EndChunk(100, 101, bucket, 900, MemPoolChunkEndReason::CONFIRMED);
    stats.EndChunk(100, 101, bucket, 600, MemPoolChunkEndReason::EXPIRY);
    stats.Mature(100, 101);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(2, 0.01, 0.95, nullptr), 900);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(1, 0.01, 0.50, nullptr), 950);

    stats.UpdateMovingAverages(1);
    stats.EndChunk(100, 102, bucket, 1000, MemPoolChunkEndReason::CONFIRMED);
    stats.Mature(101, 102);
    // The unknown remains visible, but contributes neither fee nor weight to
    // the quote. Target one retains the known miss from the late confirmation.
    BOOST_CHECK_EQUAL(At(2).all.Unknown(), 1);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(2, 0.01, 0.95, nullptr), (900 * 0.5 + 1000) / 1.5);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(1, 0.01, 0.50, nullptr), 950);
}

BOOST_AUTO_TEST_CASE(unknown_outcomes_do_not_supply_estimation_support)
{
    for (unsigned int known{0}; known <= 2; ++known) {
        ChunkStatsFixture test;
        for (unsigned int i{0}; i < known; ++i) {
            const auto bucket = test.stats.NewChunk(100, 900);
            test.stats.EndChunk(100, 101, bucket, 900, MemPoolChunkEndReason::CONFIRMED);
        }
        for (unsigned int i{0}; i < 20; ++i) {
            const auto bucket = test.stats.NewChunk(100, 600);
            test.stats.EndChunk(100, 101, bucket, 600, MemPoolChunkEndReason::EXPIRY);
        }
        BOOST_CHECK(!test.stats.Mature(100, 101));
        BOOST_CHECK_EQUAL(test.At(1).all.Unknown(), 20);
        BOOST_CHECK_EQUAL(test.At(1).all.success, known);
        // With decay 0.5, sufficient=1 requires two known outcomes. Even a
        // zero success threshold cannot make unknown-only evidence sufficient.
        BOOST_CHECK_EQUAL(test.stats.EstimateMedianVal(1, 1, 0, nullptr), known == 2 ? 900 : -1);
    }
}

BOOST_AUTO_TEST_CASE(unknown_outcomes_do_not_move_the_median_bucket)
{
    for (unsigned int i{0}; i < 4; ++i) {
        const double rate = i < 3 ? 900 : 1900;
        const auto bucket = stats.NewChunk(100, rate);
        stats.EndChunk(100, 101, bucket, rate, MemPoolChunkEndReason::CONFIRMED);
    }
    for (unsigned int i{0}; i < 10; ++i) {
        const auto bucket = stats.NewChunk(100, 1800);
        stats.EndChunk(100, 101, bucket, 1800, MemPoolChunkEndReason::REPLACED);
    }
    stats.Mature(100, 101);
    ChunkConfirmStats::Result result;
    // The range needs all four known samples; three of them are in the lower
    // bucket. The ten unknowns must not provide support or change its median.
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(1, 2, 0.95, &result), 900);
    BOOST_CHECK_EQUAL(result.pass.success, 4);
    BOOST_CHECK_EQUAL(result.pass.Unknown(), 10);
    BOOST_CHECK_CLOSE_FRACTION(result.pass.Lower(), 4.0 / 14, 1e-12);
}

BOOST_AUTO_TEST_CASE(ending_time_does_not_change_past_weights)
{
    ChunkStatsFixture ended;
    const auto bucket = stats.NewChunk(100, 1000);
    ended.stats.NewChunk(100, 1000);
    for (unsigned int height{101}; height <= 103; ++height) {
        stats.UpdateMovingAverages(1);
        ended.stats.UpdateMovingAverages(1);
        if (height == 103) ended.stats.EndChunk(100, height, bucket, 1000, MemPoolChunkEndReason::EVICTION);
        stats.Mature(height - 1, height);
        ended.stats.Mature(height - 1, height);
    }
    BOOST_CHECK_EQUAL(At(1).all.failure, 0.25);
    BOOST_CHECK_EQUAL(ended.At(1).all.failure, At(1).all.failure);
    BOOST_CHECK_EQUAL(ended.At(2).all.failure, At(2).all.failure);
    BOOST_CHECK_EQUAL(At(3).all.failure, 1);
    BOOST_CHECK_EQUAL(ended.At(3).all.failure, 0);
    BOOST_CHECK_EQUAL(ended.At(3).all.Unknown(), 1);
    BOOST_CHECK_EQUAL(ended.stats.EstimateMedianVal(1, 0.01, 0, nullptr), 1000);
    BOOST_CHECK_EQUAL(ended.stats.EstimateMedianVal(3, 0.01, 0, nullptr), -1);
}

BOOST_AUTO_TEST_CASE(same_height_endings_do_not_train)
{
    const auto bucket = stats.NewChunk(100, 1000);
    stats.NewChunk(100, 1000);
    stats.EndChunk(100, 100, bucket, 1000, MemPoolChunkEndReason::REPLACED);
    stats.EndChunk(100, 100, bucket, 1000, MemPoolChunkEndReason::CONFIRMED);
    BOOST_CHECK_EQUAL(stats.CohortHeights(), 0U);
    BOOST_CHECK(!stats.Mature(100, 104));
    BOOST_CHECK_EQUAL(At(1).all.Total(), 0);
    BOOST_CHECK_EQUAL(At(4).all.Total(), 0);
}

BOOST_AUTO_TEST_CASE(scaled_deadlines_and_bounded_retention)
{
    ChunkConfirmStats scaled{buckets, /*periods=*/3, /*decay=*/0.5, /*scale=*/2};
    const auto bucket = scaled.NewChunk(100, 1000);
    scaled.NewChunk(100, 1000);
    scaled.EndChunk(100, 101, bucket, 1000, MemPoolChunkEndReason::CONFIRMED);
    BOOST_CHECK(!scaled.Mature(100, 101));
    ChunkConfirmStats::Result result;
    scaled.EstimateMedianVal(1, 0.01, 0.95, &result);
    BOOST_CHECK_EQUAL(result.target, 2U);
    BOOST_CHECK_EQUAL(result.all.success, 1);
    BOOST_CHECK_EQUAL(scaled.CohortHeights(), 1U);

    // The remaining observation stays until the longest deadline, while the
    // confirmed one must not be recorded again when any deadline is reached.
    scaled.UpdateMovingAverages(1);
    BOOST_CHECK(scaled.Mature(101, 102));
    scaled.EstimateMedianVal(1, 0.01, 0.95, &result);
    BOOST_CHECK_EQUAL(result.all.success, 0.5);
    BOOST_CHECK_EQUAL(result.all.failure, 1);
    BOOST_CHECK_EQUAL(scaled.CohortHeights(), 1U);
    scaled.UpdateMovingAverages(4);
    BOOST_CHECK(scaled.Mature(102, 106));
    BOOST_CHECK_EQUAL(scaled.CohortHeights(), 0U);
    scaled.EstimateMedianVal(6, 0.01, 0.95, &result);
    BOOST_CHECK_EQUAL(result.all.success, 0.03125);
    BOOST_CHECK_EQUAL(result.all.failure, 1);
    scaled.Reset();
    scaled.EstimateMedianVal(6, 0.01, 0.95, &result);
    BOOST_CHECK_EQUAL(result.all.Total(), 0);
}

BOOST_AUTO_TEST_CASE(saved_pending_outcomes_become_unknown)
{
    const auto bucket = stats.NewChunk(100, 900);
    stats.NewChunk(100, 600);
    stats.EndChunk(100, 101, bucket, 900, MemPoolChunkEndReason::CONFIRMED);
    stats.Mature(100, 101);
    stats.NewChunk(101, 1000);
    AutoFile file{std::tmpfile()};
    BOOST_REQUIRE(!file.IsNull());
    stats.Write(file, 101);
    file.seek(0, SEEK_SET);
    ChunkStatsFixture restored;
    restored.stats.Read(file, buckets.size(), 101);
    restored.stats.CheckPending({}, 101);
    BOOST_CHECK_EQUAL(restored.stats.CohortHeights(), 1U);
    BOOST_CHECK_EQUAL(restored.At(1).all.success, 1);
    BOOST_CHECK_EQUAL(restored.At(1).all.failure, 1);
    BOOST_CHECK_EQUAL(restored.stats.EstimateMedianVal(1, 0.01, 0.50, nullptr), 750);
    restored.stats.UpdateMovingAverages(1);
    restored.stats.Mature(101, 102);
    BOOST_CHECK_EQUAL(restored.At(2).all.success, 0.5);
    BOOST_CHECK_EQUAL(restored.At(2).all.failure, 0);
    BOOST_CHECK_EQUAL(restored.At(2).all.Unknown(), 1);
    BOOST_CHECK_EQUAL(restored.stats.EstimateMedianVal(2, 0.01, 0.95, nullptr), 900);

    // Saving must leave live identities and their future outcomes untouched.
    stats.CheckPending({{100, {{bucket, 1}}}, {101, {{bucket, 1}}}}, 101);
    stats.UpdateMovingAverages(1);
    stats.Mature(101, 102);
    BOOST_CHECK_EQUAL(At(2).all.failure, 1);
    BOOST_CHECK_EQUAL(At(2).all.Unknown(), 0);
    BOOST_CHECK_EQUAL(stats.EstimateMedianVal(2, 0.01, 0.30, nullptr), 700);

    // Once the saved pending cohort expires, the already saved success must
    // only have decayed; it must never be resurrected at a later deadline.
    restored.stats.UpdateMovingAverages(2);
    restored.stats.Mature(102, 104);
    BOOST_CHECK_EQUAL(restored.stats.CohortHeights(), 0U);
    BOOST_CHECK_EQUAL(restored.At(4).all.success, 0.125);
    BOOST_CHECK_EQUAL(restored.At(4).all.Unknown(), 1);
    BOOST_CHECK_EQUAL(restored.stats.EstimateMedianVal(4, 0.01, 0.95, nullptr), 900);
    BOOST_REQUIRE_EQUAL(file.fclose(), 0);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE_END()
