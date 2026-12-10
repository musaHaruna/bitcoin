// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <kernel/mempool_entry.h>
#include <policy/fees/block_policy_estimator.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdio>
#include <cmath>
#include <limits>
#include <map>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace {

MemPoolChunk MakeChunk(uint64_t id, CAmount fee = 2000, int32_t weight = 800, bool eligible = true)
{
    HashWriter writer;
    writer << id;
    return MemPoolChunk{FeeFrac{fee, weight}, writer.GetHash(), eligible};
}

std::vector<uint256> ChunkHashes(const std::vector<MemPoolChunk>& chunks)
{
    std::vector<uint256> hashes;
    for (const auto& chunk : chunks) hashes.push_back(chunk.m_chunk_hash);
    return hashes;
}

struct ObservationCounts {
    double total;
    double success;
    double pending;
    double failure;
    double unknown;
};

/** Deliver the same owned event contract used by the mempool publisher. */
struct ChunkEstimatorHarness {
    CBlockPolicyEstimator estimator{fs::path{}, false};
    uint64_t next_sequence{1};

    MemPoolChunksUpdate MakeUpdate(std::optional<unsigned int> height,
                                  std::vector<MemPoolChunk> old_chunks = {},
                                  std::vector<MemPoolChunk> new_chunks = {},
                                  MemPoolUpdateCause cause = MemPoolUpdateCause::TRANSACTIONS,
                                  std::vector<uint256> confirmed = {},
                                  bool current = true)
    {
        MemPoolChunksUpdate update{
            .old_chunks = {},
            .new_chunks = std::move(new_chunks),
            .observation_height = height,
            .chainstate_is_current = current,
            .cause = cause,
            .sequence = next_sequence++,
        };
        auto ending = MemPoolChunkEndReason::PACKAGE_CHANGED;
        if (cause == MemPoolUpdateCause::BLOCK) ending = MemPoolChunkEndReason::BLOCK_CHANGED;
        if (cause == MemPoolUpdateCause::REMOVAL) ending = MemPoolChunkEndReason::REPLACED;
        if (cause == MemPoolUpdateCause::PRIORITISATION) ending = MemPoolChunkEndReason::LOCAL_POLICY;
        if (cause == MemPoolUpdateCause::REORDERING) ending = MemPoolChunkEndReason::REORDERING;
        for (const auto& chunk : old_chunks) update.old_chunks.emplace(chunk.m_chunk_hash, ending);
        for (const auto& hash : confirmed) update.old_chunks.at(hash) = MemPoolChunkEndReason::CONFIRMED;
        return update;
    }

    void Send(const MemPoolChunksUpdate& update)
    {
        estimator.processMempoolUpdate(update);
        estimator.SanityCheck();
    }

    void Update(std::optional<unsigned int> height,
                std::vector<MemPoolChunk> old_chunks = {},
                std::vector<MemPoolChunk> new_chunks = {},
                MemPoolUpdateCause cause = MemPoolUpdateCause::TRANSACTIONS,
                std::vector<uint256> confirmed = {},
                bool current = true)
    {
        Send(MakeUpdate(height, std::move(old_chunks), std::move(new_chunks), cause, std::move(confirmed), current));
    }

    void Block(unsigned int height, std::vector<MemPoolChunk> old_chunks = {},
               std::vector<MemPoolChunk> new_chunks = {}, std::vector<uint256> confirmed = {})
    {
        Update(height, std::move(old_chunks), std::move(new_chunks), MemPoolUpdateCause::BLOCK, std::move(confirmed));
    }

    void Confirm(unsigned int height, const std::vector<MemPoolChunk>& chunks)
    {
        Block(height, chunks, {}, ChunkHashes(chunks));
    }

    ObservationCounts Counts(int target = 1, FeeEstimateHorizon horizon = FeeEstimateHorizon::SHORT_HALFLIFE) const
    {
        EstimationResult result;
        estimator.estimateRawFee(target, .95, horizon, &result);
        return {
            result.all.Total(),
            result.all.success,
            double(result.active_observations),
            result.all.failure,
            result.all.Unknown(),
        };
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(blockpolicyestimator_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(BlockPolicyEstimates)
{
    ChunkEstimatorHarness test;
    auto& fee_estimator = test.estimator;
    constexpr CAmount BASE_FEE{2000};
    constexpr CAmount DELTA_FEE{100};
    constexpr int32_t CHUNK_WEIGHT{800};
    const CFeeRate base_rate{BASE_FEE, CHUNK_WEIGHT / 4};
    std::array<std::vector<MemPoolChunk>, 10> pending;
    uint64_t id{0};
    unsigned int height{0};

    const auto add_chunks = [&] {
        std::vector<MemPoolChunk> added;
        for (size_t bucket = 0; bucket < pending.size(); ++bucket) {
            for (int count = 0; count < 4; ++count) {
                const auto chunk = MakeChunk(++id, BASE_FEE * (bucket + 1), CHUNK_WEIGHT);
                pending[bucket].push_back(chunk);
                added.push_back(chunk);
            }
        }
        // Explicit height zero is a valid context, unlike an absent height.
        test.Update(height, {}, std::move(added));
    };

    const auto take_bucket = [&](size_t bucket, std::vector<MemPoolChunk>& block) {
        block.insert(block.end(), pending[bucket].begin(), pending[bucket].end());
        pending[bucket].clear();
    };

    // Preserve the original fee-curve experiment: forty observations per block,
    // with the highest-fee observations selected most frequently.
    while (height < 200) {
        add_chunks();
        std::vector<MemPoolChunk> block;
        for (unsigned int offset = 0; offset <= height % 10; ++offset) {
            take_bucket(9 - offset, block);
        }
        test.Confirm(++height, block);
        if (height == 3) {
            BOOST_CHECK(fee_estimator.estimateFee(1) == CFeeRate{0});
            // Known successes supply target-two support immediately.
            BOOST_CHECK_GT(fee_estimator.estimateFee(2).GetFeePerK(), 0);
        }
    }

    std::vector<CAmount> original_estimates;
    for (int target = 1; target < 10; ++target) {
        original_estimates.push_back(fee_estimator.estimateFee(target).GetFeePerK());
        if (target > 2) BOOST_CHECK(original_estimates[target - 1] <= original_estimates[target - 2]);
        if (target % 2 == 0) {
            const int multiple{11 - target};
            BOOST_CHECK(original_estimates[target - 1] < multiple * base_rate.GetFeePerK() + DELTA_FEE);
            BOOST_CHECK(original_estimates[target - 1] > multiple * base_rate.GetFeePerK() - DELTA_FEE);
        }
    }
    for (int target = 10; target <= 48; ++target) original_estimates.push_back(fee_estimator.estimateFee(target).GetFeePerK());

    // Empty blocks still advance and decay the estimator exactly once.
    while (height < 250) test.Block(++height);
    BOOST_CHECK(fee_estimator.estimateFee(1) == CFeeRate{0});
    for (int target = 2; target < 10; ++target) {
        BOOST_CHECK(fee_estimator.estimateFee(target).GetFeePerK() < original_estimates[target - 1] + DELTA_FEE);
        BOOST_CHECK(fee_estimator.estimateFee(target).GetFeePerK() > original_estimates[target - 1] - DELTA_FEE);
    }

    // Congestion: new observations arrive but none confirms for fifteen blocks.
    while (height < 265) {
        add_chunks();
        test.Block(++height);
    }
    for (int target = 1; target < 10; ++target) {
        BOOST_CHECK(fee_estimator.estimateFee(target) == CFeeRate{0} ||
                    fee_estimator.estimateFee(target).GetFeePerK() > original_estimates[target - 1] - DELTA_FEE);
    }

    std::vector<MemPoolChunk> block;
    for (size_t bucket = 0; bucket < pending.size(); ++bucket) take_bucket(bucket, block);
    test.Confirm(++height, block);
    for (int target = 2; target < 10; ++target) {
        BOOST_CHECK(fee_estimator.estimateFee(target) == CFeeRate{0} ||
                    fee_estimator.estimateFee(target).GetFeePerK() > original_estimates[target - 1] - DELTA_FEE);
    }

    // Continue through height 665 with every observation confirming next block.
    while (height < 665) {
        add_chunks();
        block.clear();
        for (size_t bucket = 0; bucket < pending.size(); ++bucket) take_bucket(bucket, block);
        test.Confirm(++height, block);
    }
    BOOST_CHECK(fee_estimator.estimateFee(1) == CFeeRate{0});
    for (int target = 2; target < 9; ++target) {
        BOOST_CHECK(fee_estimator.estimateFee(target).GetFeePerK() < original_estimates[target - 1] - DELTA_FEE);
    }
}

BOOST_AUTO_TEST_CASE(ConfirmationRequiresBlockBoundary)
{
    ChunkEstimatorHarness test;
    const auto chunk = MakeChunk(1);
    test.Update(100, {}, {chunk});
    test.Block(101);
    // A removal alone cannot supply confirmation evidence, even if mislabeled.
    test.Update(101, {chunk}, {}, MemPoolUpdateCause::REMOVAL, {chunk.m_chunk_hash});
    BOOST_CHECK_EQUAL(test.Counts().failure, 1);
    BOOST_CHECK_EQUAL(test.Counts().pending, 0);
    test.Block(102);
    BOOST_CHECK_EQUAL(test.Counts(2).success, 0);
    BOOST_CHECK_EQUAL(test.Counts(2).unknown, 1);
}

BOOST_AUTO_TEST_CASE(ChunkPartialConfirmationAndSurvivorAge)
{
    ChunkEstimatorHarness test;
    const auto parent_child = MakeChunk(1);
    const auto child = MakeChunk(2);
    test.Update(100, {}, {parent_child});
    // Only the parent was mined. There is no full-confirmation evidence for
    // the old chunk; the surviving child starts a new observation at 101.
    auto block = test.MakeUpdate(101, {parent_child}, {child}, MemPoolUpdateCause::BLOCK);
    block.old_chunks.at(parent_child.m_chunk_hash) = MemPoolChunkEndReason::BLOCK_CHANGED;
    test.Send(block);
    BOOST_CHECK_EQUAL(test.Counts().total, 1);
    BOOST_CHECK_EQUAL(test.Counts().failure, 0);
    BOOST_CHECK_EQUAL(test.Counts().unknown, 1);
    test.Confirm(102, {child});
    BOOST_CHECK_CLOSE_FRACTION(test.Counts().total, 1 + .962, 1e-12);
    BOOST_CHECK_EQUAL(test.Counts().success, 1);
    BOOST_CHECK_EQUAL(test.Counts().pending, 0);
    BOOST_CHECK_CLOSE_FRACTION(test.Counts().unknown, .962, 1e-12);
}

BOOST_AUTO_TEST_CASE(UnchangedChunkRetainsAge)
{
    for (const auto cause : {MemPoolUpdateCause::TRANSACTIONS, MemPoolUpdateCause::BLOCK}) {
        ChunkEstimatorHarness test;
        const auto survivor = MakeChunk(1), mined = MakeChunk(2);
        test.Update(100, {}, {survivor, mined});
        test.Block(101, {survivor, mined}, {survivor}, {mined.m_chunk_hash});
        if (cause == MemPoolUpdateCause::TRANSACTIONS) test.Update(101, {survivor}, {survivor});
        BOOST_CHECK_EQUAL(test.Counts().pending, 1);
        BOOST_CHECK_EQUAL(test.Counts().failure, 1);
        test.Confirm(102, {survivor});
        BOOST_CHECK_CLOSE_FRACTION(test.Counts(1).total, 2 * .962, 1e-12);
        BOOST_CHECK_CLOSE_FRACTION(test.Counts(1).success, .962, 1e-12);
        BOOST_CHECK_CLOSE_FRACTION(test.Counts(2).success, 1 + .962, 1e-12);
    }
}

BOOST_AUTO_TEST_CASE(ChangedEconomicsStartsNewObservation)
{
    for (const bool change_weight : {false, true}) {
        BOOST_TEST_CONTEXT("change_weight=" << change_weight) {
            ChunkEstimatorHarness test;
            const auto original = MakeChunk(1);
            auto changed = original;
            changed.m_fee_rate.fee *= 2;
            if (change_weight) changed.m_fee_rate.size *= 2; // Same ratio, different offer.
            test.Update(100, {}, {original});
            test.Block(101);
            test.Update(101, {original}, {changed});
            BOOST_CHECK_EQUAL(test.Counts().failure, 1);
            test.Confirm(102, {changed});
            BOOST_CHECK_CLOSE_FRACTION(test.Counts().total, 1 + .962, 1e-12);
            BOOST_CHECK_EQUAL(test.Counts().success, 1);
            BOOST_CHECK_EQUAL(test.Counts().pending, 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(EarlyEndingsRemainUnknownForLaterTargets)
{
    ChunkEstimatorHarness test;
    std::vector<MemPoolChunk> all, withdrawn, survivors;
    for (uint64_t i{1}; i <= 1000; ++i) {
        all.push_back(MakeChunk(i));
        (i <= 900 ? withdrawn : survivors).push_back(all.back());
    }
    test.Update(100, {}, all);
    test.Block(101);
    test.Update(101, withdrawn, {}, MemPoolUpdateCause::REMOVAL);
    for (unsigned int h{102}; h < 106; ++h) test.Block(h);
    BOOST_CHECK_EQUAL(test.Counts(6).total, 0);
    test.Confirm(106, survivors);
    const auto c = test.Counts(6);
    BOOST_CHECK_EQUAL(c.total, 1000);
    BOOST_CHECK_EQUAL(c.success, 100);
    BOOST_CHECK_EQUAL(c.failure, 0);
    BOOST_CHECK_EQUAL(c.unknown, 900);
    EstimationResult stats;
    BOOST_CHECK_EQUAL(test.estimator.estimateRawFee(6, .95, FeeEstimateHorizon::SHORT_HALFLIFE, &stats).GetFeePerK(), 10000);
    BOOST_CHECK_EQUAL(stats.pass.success, 100);
    BOOST_CHECK_EQUAL(stats.pass.Unknown(), 900);
    BOOST_CHECK_CLOSE_FRACTION(stats.all.Lower(), .1, 1e-12);
    BOOST_CHECK_EQUAL(stats.all.Upper(), 1);
    BOOST_CHECK_EQUAL(stats.all.unknown[static_cast<size_t>(MemPoolChunkEndReason::REPLACED)], 900);
    BOOST_CHECK_CLOSE_FRACTION(test.Counts(1).failure, 1000 * std::pow(.962, 5), 1e-12);
    BOOST_CHECK_EQUAL(test.estimator.estimateRawFee(1, .95, FeeEstimateHorizon::SHORT_HALFLIFE).GetFeePerK(), 0);
}

BOOST_AUTO_TEST_CASE(EarlySuccessImmediatelySupportsLongerTargets)
{
    ChunkEstimatorHarness test;
    std::vector<MemPoolChunk> chunks;
    for (uint64_t id = 0; id < 200; ++id) chunks.push_back(MakeChunk(id, 100, 400));
    test.Update(100, {}, chunks);
    test.Confirm(101, chunks);
    for (const auto& [target, horizon] : std::array{
             std::pair{6, FeeEstimateHorizon::SHORT_HALFLIFE},
             std::pair{48, FeeEstimateHorizon::MED_HALFLIFE},
             std::pair{1008, FeeEstimateHorizon::LONG_HALFLIFE}}) {
        BOOST_CHECK_EQUAL(test.Counts(target, horizon).success, 200);
        BOOST_CHECK_EQUAL(test.Counts(target, horizon).pending, 0);
        BOOST_CHECK_EQUAL(test.estimator.estimateRawFee(target, .95, horizon).GetFeePerK(), 1000);
    }

    // Passing the original deadline must only decay, not record success again.
    for (unsigned int h{102}; h <= 106; ++h) test.Block(h);
    BOOST_CHECK_CLOSE_FRACTION(test.Counts(6).success, 200 * std::pow(.962, 5), 1e-12);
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
