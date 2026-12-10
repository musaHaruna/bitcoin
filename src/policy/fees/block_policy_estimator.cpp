// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/fees/block_policy_estimator.h>

#include <common/system.h>
#include <consensus/amount.h>
#include <kernel/mempool_entry.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/log.h>
#include <util/serfloat.h>
#include <util/syserror.h>
#include <util/time.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <numeric>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <system_error>
#include <utility>

// The current format written, and the version required to read. Must be
// increased to at least 309900+1 on the next breaking change.
constexpr int CURRENT_FEES_FILE_VERSION{309900};

static constexpr double INF_FEERATE = 1e99;

std::string StringForFeeEstimateHorizon(FeeEstimateHorizon horizon)
{
    switch (horizon) {
    case FeeEstimateHorizon::SHORT_HALFLIFE: return "short";
    case FeeEstimateHorizon::MED_HALFLIFE: return "medium";
    case FeeEstimateHorizon::LONG_HALFLIFE: return "long";
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

std::string StringForBlockPolicyEstimateReason(BlockPolicyEstimateReason reason)
{
    switch (reason) {
    case BlockPolicyEstimateReason::NONE:
        return "None";
    case BlockPolicyEstimateReason::HALF_ESTIMATE:
        return "Half Target 60% Threshold";
    case BlockPolicyEstimateReason::FULL_ESTIMATE:
        return "Target 85% Threshold";
    case BlockPolicyEstimateReason::DOUBLE_ESTIMATE:
        return "Double Target 95% Threshold";
    case BlockPolicyEstimateReason::CONSERVATIVE:
        return "Conservative Double Target longer horizon";
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

namespace {

struct EncodedDoubleFormatter
{
    template<typename Stream> void Ser(Stream &s, double v)
    {
        s << EncodeDouble(v);
    }

    template<typename Stream> void Unser(Stream& s, double& v)
    {
        uint64_t encoded;
        s >> encoded;
        v = DecodeDouble(encoded);
    }
};

} // namespace

double ChunkConfirmStats::Bucket::Unknown() const
{
    return std::accumulate(unknown.begin(), unknown.end(), 0.0);
}

uint64_t ChunkConfirmStats::Cohort::Unknown() const
{
    return std::accumulate(unknown.begin(), unknown.end(), uint64_t{0});
}

uint64_t ChunkConfirmStats::Cohort::Active() const
{
    assert(Unknown() <= count);
    return count - Unknown();
}

ChunkConfirmStats::ChunkConfirmStats(const std::vector<double>& default_buckets,
                                   unsigned int periods, double decay_in, unsigned int scale_in)
    : buckets{default_buckets}, decay{decay_in}, scale{scale_in},
      m_rows(periods, std::vector<Cell>(default_buckets.size())) {}

void ChunkConfirmStats::Add(Bucket& dest, const Bucket& source)
{
    dest.success += source.success;
    dest.failure += source.failure;
    for (size_t i{0}; i < NUM_CHUNK_END_REASONS; ++i) dest.unknown[i] += source.unknown[i];
}

void ChunkConfirmStats::ReadDouble(AutoFile& file, double& value)
{
    file >> Using<EncodedDoubleFormatter>(value);
    if (!std::isfinite(value) || value < 0) throw std::runtime_error("Invalid cohort statistic");
}

void ChunkConfirmStats::Reset()
{
    m_cohorts.clear();
    for (auto& row : m_rows) std::ranges::fill(row, Cell{});
}

unsigned int ChunkConfirmStats::NewChunk(unsigned int height, double rate)
{
    const unsigned int bucket = std::ranges::lower_bound(buckets, rate) - buckets.begin();
    auto& cohort = m_cohorts[height][bucket];
    ++cohort.count;
    cohort.fee_sum += rate;
    return bucket;
}

bool ChunkConfirmStats::EndChunk(unsigned int birth, unsigned int height, unsigned int bucket,
                                 double rate, MemPoolChunkEndReason reason)
{
    const auto start = m_cohorts.find(birth);
    if (start == m_cohorts.end()) return false; // All targets already resolved.
    auto& cohort = start->second.at(bucket);
    assert(height >= birth);
    assert(cohort.Active() > 0);
    bool recorded{false};
    if (height > birth && reason == MemPoolChunkEndReason::CONFIRMED) {
        // A known confirmation already meets every target at least this long.
        // Shorter targets retain the misses recorded at their deadlines.
        const size_t first_period = (height - birth - 1) / scale;
        for (size_t period = first_period; period < m_rows.size(); ++period) {
            auto& cell = m_rows[period][bucket];
            ++cell.outcomes.success;
            cell.fee_sum += rate;
            recorded = true;
        }
    }
    if (height == birth || reason == MemPoolChunkEndReason::CONFIRMED) {
        // Same-height endings had no block opportunity. Confirmed observations
        // were recorded above and must not enter later deadlines a second time.
        --cohort.count;
    } else {
        ++cohort.unknown.at(static_cast<size_t>(reason));
    }
    // Endings do not change earlier target results. Only still-active
    // observations can contribute fees to future known misses.
    cohort.fee_sum = cohort.Active() ? std::max(0.0, cohort.fee_sum - rate) : 0;
    if (!cohort.count) {
        start->second.erase(bucket);
        if (start->second.empty()) m_cohorts.erase(start);
    }
    return recorded;
}

void ChunkConfirmStats::UpdateMovingAverages(unsigned int blocks)
{
    const auto factor = std::pow(decay, blocks);
    for (auto& row : m_rows) for (auto& cell : row) {
        cell.outcomes.success *= factor;
        cell.outcomes.failure *= factor;
        for (auto& count : cell.outcomes.unknown) count *= factor;
        cell.fee_sum *= factor;
        if (cell.outcomes.Known() == 0) cell.fee_sum = 0;
    }
}

bool ChunkConfirmStats::Mature(unsigned int previous, unsigned int height)
{
    bool recorded{false};
    if (height == previous) return false;
    for (size_t period{0}; period < m_rows.size(); ++period) {
        const unsigned int target = (period + 1) * scale;
        if (height < target) continue;
        // Also resolves deadlines passed during an observation gap. Active
        // episodes must have been closed as unknown before advancing the clock.
        auto it = m_cohorts.lower_bound(previous >= target ? previous - target + 1 : 0);
        for (; it != m_cohorts.end() && it->first <= height - target; ++it) {
            const auto weight = std::pow(decay, height - it->first - target);
            for (const auto& [bucket, cohort] : it->second) {
                auto& cell = m_rows[period][bucket];
                cell.outcomes.failure += weight * cohort.Active();
                for (size_t i{0}; i < NUM_CHUNK_END_REASONS; ++i) cell.outcomes.unknown[i] += weight * cohort.unknown[i];
                cell.fee_sum += weight * cohort.fee_sum;
                recorded |= cohort.Active() != 0;
            }
        }
    }
    // All targets of these birth cohorts have now been recorded.
    if (height >= GetMaxConfirms()) m_cohorts.erase(m_cohorts.begin(), m_cohorts.upper_bound(height - GetMaxConfirms()));
    return recorded;
}

void ChunkConfirmStats::CheckPending(const std::map<unsigned int, std::map<unsigned int, uint64_t>>& expected, unsigned int height) const
{
    assert(m_cohorts.size() <= GetMaxConfirms());
    for (const auto& [birth, by_bucket] : expected) {
        if (height - birth >= GetMaxConfirms()) continue;
        assert(m_cohorts.contains(birth));
        for (const auto& [bucket, count] : by_bucket) assert(m_cohorts.at(birth).at(bucket).Active() == count);
    }
    for (const auto& [birth, by_bucket] : m_cohorts) for (const auto& [bucket, cohort] : by_bucket) {
        assert(birth <= height && height - birth < GetMaxConfirms());
        uint64_t active{0};
        if (const auto it = expected.find(birth); it != expected.end()) {
            if (const auto b = it->second.find(bucket); b != it->second.end()) active = b->second;
        }
        assert(cohort.Active() == active);
    }
}

double ChunkConfirmStats::EstimateMedianVal(int target, double sufficient, double threshold, Result* result) const
{
    const size_t period = (target + scale - 1) / scale - 1;
    const auto& row = m_rows.at(period);
    Bucket range, pass, fail, all;
    double support{0};
    bool passing{true}, found{false};
    size_t best_low{0}, best_high{0}, high{row.size() - 1};
    bool new_range{true};
    for (size_t b = row.size(); b-- > 0;) {
        if (result) Add(all, row[b].outcomes);
        if (new_range) { high = b; new_range = false; }
        range.start = b ? buckets[b - 1] : 0;
        range.end = buckets[high];
        Add(range, row[b].outcomes);
        support += row[b].outcomes.Known();
        if (support == 0 || support < sufficient / (1 - decay)) continue;
        support = 0;
        // Unknown outcomes remain available in diagnostics but do not affect
        // the success ratio or satisfy the minimum sample requirement.
        if (range.SuccessRatio() < threshold) {
            if (passing) fail = range;
            passing = false;
        } else {
            pass = range;
            fail = Bucket{};
            found = passing = true;
            best_low = b;
            best_high = high;
            range = Bucket{};
            new_range = true;
        }
    }
    if (passing && !new_range) fail = range;
    double median{-1};
    if (found) {
        double remaining = pass.Known() / 2;
        for (size_t b = best_low; b <= best_high; ++b) {
            const double count = row[b].outcomes.Known();
            if (count < remaining) remaining -= count;
            else if (count > 0) { median = row[b].fee_sum / count; break; }
        }
    }
    if (result) {
        result->pass = pass;
        result->fail = fail;
        all.start = 0;
        all.end = buckets.back();
        result->all = all;
        result->decay = decay;
        result->scale = scale;
        result->target = (period + 1) * scale;
        result->cohort_heights = m_cohorts.size();
    }
    return median;
}

void ChunkConfirmStats::Write(AutoFile& file, unsigned int height) const
{
    file << Using<EncodedDoubleFormatter>(decay) << scale << uint32_t(m_rows.size());
    for (const auto& row : m_rows) for (const auto& cell : row) {
        file << Using<EncodedDoubleFormatter>(cell.outcomes.success)
             << Using<EncodedDoubleFormatter>(cell.outcomes.failure)
             << Using<EncodedDoubleFormatter>(cell.fee_sum);
        for (const auto value : cell.outcomes.unknown) file << Using<EncodedDoubleFormatter>(value);
    }
    // Match EndChunk's zero-opportunity exclusion in the saved view too.
    // A periodic save must not change the running cohort or active identities.
    file << uint32_t(m_cohorts.size() - m_cohorts.contains(height));
    for (const auto& [birth, by_bucket] : m_cohorts) {
        if (birth == height) continue;
        file << birth << uint32_t(by_bucket.size());
        for (const auto& [bucket, original] : by_bucket) {
            auto cohort = original;
            // Active observations cannot be resumed across downtime. Retain
            // unknown diagnostics, but exclude their fees from future estimates.
            cohort.unknown[static_cast<size_t>(MemPoolChunkEndReason::OBSERVATION_LOST)] += cohort.Active();
            cohort.fee_sum = 0;
            file << bucket << cohort.count;
            for (const auto count : cohort.unknown) file << count;
            file << Using<EncodedDoubleFormatter>(cohort.fee_sum);
        }
    }
}

void ChunkConfirmStats::Read(AutoFile& file, size_t num_buckets, unsigned int best_height)
{
    double file_decay;
    unsigned int file_scale;
    uint32_t periods;
    ReadDouble(file, file_decay);
    file >> file_scale >> periods;
    if (file_decay != decay || file_scale != scale || periods != m_rows.size()) throw std::runtime_error("Invalid cohort horizon");
    m_rows.assign(periods, std::vector<Cell>(num_buckets));
    for (auto& row : m_rows) for (auto& cell : row) {
        ReadDouble(file, cell.outcomes.success);
        ReadDouble(file, cell.outcomes.failure);
        ReadDouble(file, cell.fee_sum);
        for (auto& value : cell.outcomes.unknown) ReadDouble(file, value);
        if (cell.outcomes.unknown[0] != 0 || !std::isfinite(cell.outcomes.Total()) ||
            (cell.outcomes.Known() == 0 && cell.fee_sum != 0)) throw std::runtime_error("Invalid cohort outcomes");
    }
    uint32_t cohorts;
    file >> cohorts;
    if (cohorts > GetMaxConfirms()) throw std::runtime_error("Too many pending cohorts");
    for (uint32_t i{0}; i < cohorts; ++i) {
        unsigned int birth;
        uint32_t entries;
        file >> birth >> entries;
        if (birth > best_height || best_height - birth >= GetMaxConfirms() || entries == 0 || entries > num_buckets || m_cohorts.contains(birth)) throw std::runtime_error("Invalid pending cohort");
        auto& by_bucket = m_cohorts[birth];
        for (uint32_t j{0}; j < entries; ++j) {
            unsigned int bucket;
            Cohort cohort;
            file >> bucket >> cohort.count;
            for (auto& count : cohort.unknown) file >> count;
            ReadDouble(file, cohort.fee_sum);
            if (bucket >= num_buckets || by_bucket.contains(bucket) || cohort.count == 0 || cohort.unknown[0] != 0) throw std::runtime_error("Invalid pending cohort bucket");
            uint64_t remaining = cohort.count;
            for (const auto value : cohort.unknown) {
                if (value > remaining) throw std::runtime_error("Invalid pending outcome count");
                remaining -= value;
            }
            if (remaining != 0 || cohort.fee_sum != 0) throw std::runtime_error("Persisted active observation");
            by_bucket.emplace(bucket, cohort);
        }
    }
}

/**
 * We will instantiate an instance of this class to track transactions that were
 * included in a block. We will lump transactions into a bucket according to their
 * approximate feerate and then track how long it took for those txs to be included in a block
 *
 * The tracking of unconfirmed (mempool) transactions is completely independent of the
 * historical tracking of transactions that have been confirmed in a block.
 */
class TxConfirmStats
{
private:
    //Define the buckets we will group transactions into
    const std::vector<double>& buckets;              // The upper-bound of the range for the bucket (inclusive)
    const std::map<double, unsigned int>& bucketMap; // Map of bucket upper-bound to index into all vectors by bucket

    // For each bucket X:
    // Count the total # of txs in each bucket
    // Track the historical moving average of this total over blocks
    std::vector<double> txCtAvg;

    // Count the total # of txs confirmed within Y blocks in each bucket
    // Track the historical moving average of these totals over blocks
    std::vector<std::vector<double>> confAvg; // confAvg[Y][X]

    // Track moving avg of txs which have been evicted from the mempool
    // after failing to be confirmed within Y blocks
    std::vector<std::vector<double>> failAvg; // failAvg[Y][X]

    // Sum the total feerate of all tx's in each bucket
    // Track the historical moving average of this total over blocks
    std::vector<double> m_feerate_avg;

    // Combine the conf counts with tx counts to calculate the confirmation % for each Y,X
    // Combine the total value with the tx counts to calculate the avg feerate per bucket

    double decay;

    // Resolution (# of blocks) with which confirmations are tracked
    unsigned int scale;

    // Mempool counts of outstanding transactions
    // For each bucket X, track the number of transactions in the mempool
    // that are unconfirmed for each possible confirmation value Y
    std::vector<std::vector<int> > unconfTxs;  //unconfTxs[Y][X]
    // transactions still unconfirmed after GetMaxConfirms for each bucket
    std::vector<int> oldUnconfTxs;

    void resizeInMemoryCounters(size_t newbuckets);

public:
    /**
     * Create new TxConfirmStats. This is called by BlockPolicyEstimator's
     * constructor with default values.
     * @param defaultBuckets contains the upper limits for the bucket boundaries
     * @param maxPeriods max number of periods to track
     * @param decay how much to decay the historical moving average per block
     */
    TxConfirmStats(const std::vector<double>& defaultBuckets, const std::map<double, unsigned int>& defaultBucketMap,
                   unsigned int maxPeriods, double decay, unsigned int scale);

    /** Roll the circular buffer for unconfirmed txs*/
    void ClearCurrent(unsigned int nBlockHeight);

    /**
     * Record a new transaction data point in the current block stats
     * @param blocksToConfirm the number of blocks it took this transaction to confirm
     * @param val the feerate of the transaction
     * @warning blocksToConfirm is 1-based and has to be >= 1
     */
    void Record(int blocksToConfirm, double val);

    /** Record a new transaction entering the mempool*/
    unsigned int NewTx(unsigned int nBlockHeight, double val);

    /** Remove a transaction from mempool tracking stats*/
    void removeTx(unsigned int entryHeight, unsigned int nBestSeenHeight,
                  unsigned int bucketIndex, bool inBlock);

    /** Update our estimates by decaying our historical moving average and updating
        with the data gathered from the current block */
    void UpdateMovingAverages();

    /**
     * Calculate a feerate estimate.  Find the lowest value bucket (or range of buckets
     * to make sure we have enough data points) whose transactions still have sufficient likelihood
     * of being confirmed within the target number of confirmations
     * @param confTarget target number of confirmations
     * @param sufficientTxVal required average number of transactions per block in a bucket range
     * @param minSuccess the success probability we require
     * @param nBlockHeight the current block height
     */
    double EstimateMedianVal(int confTarget, double sufficientTxVal,
                             double minSuccess, unsigned int nBlockHeight,
                             EstimationResult *result = nullptr) const;

    /** Return the max number of confirms we're tracking */
    unsigned int GetMaxConfirms() const { return scale * confAvg.size(); }

    /** Write state of estimation data to a file*/
    void Write(AutoFile& fileout) const;

    /**
     * Read saved state of estimation data from a file and replace all internal data structures and
     * variables with this state.
     */
    void Read(AutoFile& filein, size_t numBuckets);
};


TxConfirmStats::TxConfirmStats(const std::vector<double>& defaultBuckets,
                                const std::map<double, unsigned int>& defaultBucketMap,
                               unsigned int maxPeriods, double _decay, unsigned int _scale)
    : buckets(defaultBuckets), bucketMap(defaultBucketMap), decay(_decay), scale(_scale)
{
    assert(_scale != 0 && "_scale must be non-zero");
    confAvg.resize(maxPeriods);
    failAvg.resize(maxPeriods);
    for (unsigned int i = 0; i < maxPeriods; i++) {
        confAvg[i].resize(buckets.size());
        failAvg[i].resize(buckets.size());
    }

    txCtAvg.resize(buckets.size());
    m_feerate_avg.resize(buckets.size());

    resizeInMemoryCounters(buckets.size());
}

void TxConfirmStats::resizeInMemoryCounters(size_t newbuckets) {
    // newbuckets must be passed in because the buckets referred to during Read have not been updated yet.
    unconfTxs.resize(GetMaxConfirms());
    for (unsigned int i = 0; i < unconfTxs.size(); i++) {
        unconfTxs[i].resize(newbuckets);
    }
    oldUnconfTxs.resize(newbuckets);
}

// Roll the unconfirmed txs circular buffer
void TxConfirmStats::ClearCurrent(unsigned int nBlockHeight)
{
    for (unsigned int j = 0; j < buckets.size(); j++) {
        oldUnconfTxs[j] += unconfTxs[nBlockHeight % unconfTxs.size()][j];
        unconfTxs[nBlockHeight%unconfTxs.size()][j] = 0;
    }
}


void TxConfirmStats::Record(int blocksToConfirm, double feerate)
{
    // blocksToConfirm is 1-based
    if (blocksToConfirm < 1)
        return;
    int periodsToConfirm = (blocksToConfirm + scale - 1) / scale;
    unsigned int bucketindex = bucketMap.lower_bound(feerate)->second;
    for (size_t i = periodsToConfirm; i <= confAvg.size(); i++) {
        confAvg[i - 1][bucketindex]++;
    }
    txCtAvg[bucketindex]++;
    m_feerate_avg[bucketindex] += feerate;
}

void TxConfirmStats::UpdateMovingAverages()
{
    assert(confAvg.size() == failAvg.size());
    for (unsigned int j = 0; j < buckets.size(); j++) {
        for (unsigned int i = 0; i < confAvg.size(); i++) {
            confAvg[i][j] *= decay;
            failAvg[i][j] *= decay;
        }
        m_feerate_avg[j] *= decay;
        txCtAvg[j] *= decay;
    }
}

// returns -1 on error conditions
double TxConfirmStats::EstimateMedianVal(int confTarget, double sufficientTxVal,
                                         double successBreakPoint, unsigned int nBlockHeight,
                                         EstimationResult *result) const
{
    // Counters for a bucket (or range of buckets)
    double nConf = 0; // Number of tx's confirmed within the confTarget
    double totalNum = 0; // Total number of tx's that were ever confirmed
    int extraNum = 0;  // Number of tx's still in mempool for confTarget or longer
    double failNum = 0; // Number of tx's that were never confirmed but removed from the mempool after confTarget
    const int periodTarget = (confTarget + scale - 1) / scale;
    const int maxbucketindex = buckets.size() - 1;

    // We'll combine buckets until we have enough samples.
    // The near and far variables will define the range we've combined
    // The best variables are the last range we saw which still had a high
    // enough confirmation rate to count as success.
    // The cur variables are the current range we're counting.
    unsigned int curNearBucket = maxbucketindex;
    unsigned int bestNearBucket = maxbucketindex;
    unsigned int curFarBucket = maxbucketindex;
    unsigned int bestFarBucket = maxbucketindex;

    // We'll always group buckets into sets that meet sufficientTxVal --
    // this ensures that we're using consistent groups between different
    // confirmation targets.
    double partialNum = 0;

    bool foundAnswer = false;
    unsigned int bins = unconfTxs.size();
    bool newBucketRange = true;
    bool passing = true;
    EstimatorBucket passBucket;
    EstimatorBucket failBucket;

    // Start counting from highest feerate transactions
    for (int bucket = maxbucketindex; bucket >= 0; --bucket) {
        if (newBucketRange) {
            curNearBucket = bucket;
            newBucketRange = false;
        }
        curFarBucket = bucket;
        nConf += confAvg[periodTarget - 1][bucket];
        partialNum += txCtAvg[bucket];
        totalNum += txCtAvg[bucket];
        failNum += failAvg[periodTarget - 1][bucket];
        for (unsigned int confct = confTarget; confct < GetMaxConfirms(); confct++)
            extraNum += unconfTxs[(nBlockHeight - confct) % bins][bucket];
        extraNum += oldUnconfTxs[bucket];
        // If we have enough transaction data points in this range of buckets,
        // we can test for success
        // (Only count the confirmed data points, so that each confirmation count
        // will be looking at the same amount of data and same bucket breaks)

        if (partialNum < sufficientTxVal / (1 - decay)) {
            // the buckets we've added in this round aren't sufficient
            // so keep adding
            continue;
        } else {
            partialNum = 0; // reset for the next range we'll add

            double curPct = nConf / (totalNum + failNum + extraNum);

            // Check to see if we are no longer getting confirmed at the success rate
            if (curPct < successBreakPoint) {
                if (passing == true) {
                    // First time we hit a failure record the failed bucket
                    unsigned int failMinBucket = std::min(curNearBucket, curFarBucket);
                    unsigned int failMaxBucket = std::max(curNearBucket, curFarBucket);
                    failBucket.start = failMinBucket ? buckets[failMinBucket - 1] : 0;
                    failBucket.end = buckets[failMaxBucket];
                    failBucket.withinTarget = nConf;
                    failBucket.totalConfirmed = totalNum;
                    failBucket.inMempool = extraNum;
                    failBucket.leftMempool = failNum;
                    passing = false;
                }
                continue;
            }
            // Otherwise update the cumulative stats, and the bucket variables
            // and reset the counters
            else {
                failBucket = EstimatorBucket(); // Reset any failed bucket, currently passing
                foundAnswer = true;
                passing = true;
                passBucket.withinTarget = nConf;
                nConf = 0;
                passBucket.totalConfirmed = totalNum;
                totalNum = 0;
                passBucket.inMempool = extraNum;
                passBucket.leftMempool = failNum;
                failNum = 0;
                extraNum = 0;
                bestNearBucket = curNearBucket;
                bestFarBucket = curFarBucket;
                newBucketRange = true;
            }
        }
    }

    double median = -1;
    double txSum = 0;

    // Calculate the "average" feerate of the best bucket range that met success conditions
    // Find the bucket with the median transaction and then report the average feerate from that bucket
    // This is a compromise between finding the median which we can't since we don't save all tx's
    // and reporting the average which is less accurate
    unsigned int minBucket = std::min(bestNearBucket, bestFarBucket);
    unsigned int maxBucket = std::max(bestNearBucket, bestFarBucket);
    for (unsigned int j = minBucket; j <= maxBucket; j++) {
        txSum += txCtAvg[j];
    }
    if (foundAnswer && txSum != 0) {
        txSum = txSum / 2;
        for (unsigned int j = minBucket; j <= maxBucket; j++) {
            if (txCtAvg[j] < txSum)
                txSum -= txCtAvg[j];
            else { // we're in the right bucket
                median = m_feerate_avg[j] / txCtAvg[j];
                break;
            }
        }

        passBucket.start = minBucket ? buckets[minBucket-1] : 0;
        passBucket.end = buckets[maxBucket];
    }

    // If we were passing until we reached last few buckets with insufficient data, then report those as failed
    if (passing && !newBucketRange) {
        unsigned int failMinBucket = std::min(curNearBucket, curFarBucket);
        unsigned int failMaxBucket = std::max(curNearBucket, curFarBucket);
        failBucket.start = failMinBucket ? buckets[failMinBucket - 1] : 0;
        failBucket.end = buckets[failMaxBucket];
        failBucket.withinTarget = nConf;
        failBucket.totalConfirmed = totalNum;
        failBucket.inMempool = extraNum;
        failBucket.leftMempool = failNum;
    }

    float passed_within_target_perc = 0.0;
    float failed_within_target_perc = 0.0;
    if ((passBucket.totalConfirmed + passBucket.inMempool + passBucket.leftMempool)) {
        passed_within_target_perc = 100 * passBucket.withinTarget / (passBucket.totalConfirmed + passBucket.inMempool + passBucket.leftMempool);
    }
    if ((failBucket.totalConfirmed + failBucket.inMempool + failBucket.leftMempool)) {
        failed_within_target_perc = 100 * failBucket.withinTarget / (failBucket.totalConfirmed + failBucket.inMempool + failBucket.leftMempool);
    }

    LogDebug(BCLog::ESTIMATEFEE, "FeeEst: %d > %.0f%% decay %.5f: feerate: %g from (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
             confTarget, 100.0 * successBreakPoint, decay,
             median, passBucket.start, passBucket.end,
             passed_within_target_perc,
             passBucket.withinTarget, passBucket.totalConfirmed, passBucket.inMempool, passBucket.leftMempool,
             failBucket.start, failBucket.end,
             failed_within_target_perc,
             failBucket.withinTarget, failBucket.totalConfirmed, failBucket.inMempool, failBucket.leftMempool);


    if (result) {
        result->pass = passBucket;
        result->fail = failBucket;
        result->decay = decay;
        result->scale = scale;
    }
    return median;
}

void TxConfirmStats::Write(AutoFile& fileout) const
{
    fileout << Using<EncodedDoubleFormatter>(decay);
    fileout << scale;
    fileout << Using<VectorFormatter<EncodedDoubleFormatter>>(m_feerate_avg);
    fileout << Using<VectorFormatter<EncodedDoubleFormatter>>(txCtAvg);
    fileout << Using<VectorFormatter<VectorFormatter<EncodedDoubleFormatter>>>(confAvg);
    fileout << Using<VectorFormatter<VectorFormatter<EncodedDoubleFormatter>>>(failAvg);
}

void TxConfirmStats::Read(AutoFile& filein, size_t numBuckets)
{
    // Read data file and do some very basic sanity checking
    // buckets and bucketMap are not updated yet, so don't access them
    // If there is a read failure, we'll just discard this entire object anyway
    uint64_t maxConfirms, maxPeriods;

    // The current version will store the decay with each individual TxConfirmStats and also keep a scale factor
    filein >> Using<EncodedDoubleFormatter>(decay);
    if (decay <= 0 || decay >= 1) {
        throw std::runtime_error("Corrupt estimates file. Decay must be between 0 and 1 (non-inclusive)");
    }
    filein >> scale;
    if (scale == 0) {
        throw std::runtime_error("Corrupt estimates file. Scale must be non-zero");
    }

    filein >> Using<VectorFormatter<EncodedDoubleFormatter>>(m_feerate_avg);
    if (m_feerate_avg.size() != numBuckets) {
        throw std::runtime_error("Corrupt estimates file. Mismatch in feerate average bucket count");
    }
    filein >> Using<VectorFormatter<EncodedDoubleFormatter>>(txCtAvg);
    if (txCtAvg.size() != numBuckets) {
        throw std::runtime_error("Corrupt estimates file. Mismatch in tx count bucket count");
    }
    filein >> Using<VectorFormatter<VectorFormatter<EncodedDoubleFormatter>>>(confAvg);
    maxPeriods = confAvg.size();
    maxConfirms = scale * maxPeriods;

    if (maxConfirms <= 0 || maxConfirms > 6 * 24 * 7) { // one week
        throw std::runtime_error("Corrupt estimates file.  Must maintain estimates for between 1 and 1008 (one week) confirms");
    }
    for (unsigned int i = 0; i < maxPeriods; i++) {
        if (confAvg[i].size() != numBuckets) {
            throw std::runtime_error("Corrupt estimates file. Mismatch in feerate conf average bucket count");
        }
    }

    filein >> Using<VectorFormatter<VectorFormatter<EncodedDoubleFormatter>>>(failAvg);
    if (maxPeriods != failAvg.size()) {
        throw std::runtime_error("Corrupt estimates file. Mismatch in confirms tracked for failures");
    }
    for (unsigned int i = 0; i < maxPeriods; i++) {
        if (failAvg[i].size() != numBuckets) {
            throw std::runtime_error("Corrupt estimates file. Mismatch in one of failure average bucket counts");
        }
    }

    // Resize the current block variables which aren't stored in the data file
    // to match the number of confirms and buckets
    resizeInMemoryCounters(numBuckets);

    LogDebug(BCLog::ESTIMATEFEE, "Reading estimates: %u buckets counting confirms up to %u blocks\n",
             numBuckets, maxConfirms);
}

unsigned int TxConfirmStats::NewTx(unsigned int nBlockHeight, double val)
{
    unsigned int bucketindex = bucketMap.lower_bound(val)->second;
    unsigned int blockIndex = nBlockHeight % unconfTxs.size();
    unconfTxs[blockIndex][bucketindex]++;
    return bucketindex;
}

void TxConfirmStats::removeTx(unsigned int entryHeight, unsigned int nBestSeenHeight, unsigned int bucketindex, bool inBlock)
{
    //nBestSeenHeight is not updated yet for the new block
    int blocksAgo = nBestSeenHeight - entryHeight;
    if (nBestSeenHeight == 0)  // the BlockPolicyEstimator hasn't seen any blocks yet
        blocksAgo = 0;
    if (blocksAgo < 0) {
        LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy error, blocks ago is negative for mempool tx\n");
        return;  //This can't happen because we call this with our best seen height, no entries can have higher
    }

    if (blocksAgo >= (int)unconfTxs.size()) {
        if (oldUnconfTxs[bucketindex] > 0) {
            oldUnconfTxs[bucketindex]--;
        } else {
            LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy error, mempool tx removed from >25 blocks,bucketIndex=%u already\n",
                     bucketindex);
        }
    }
    else {
        unsigned int blockIndex = entryHeight % unconfTxs.size();
        if (unconfTxs[blockIndex][bucketindex] > 0) {
            unconfTxs[blockIndex][bucketindex]--;
        } else {
            LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy error, mempool tx removed from blockIndex=%u,bucketIndex=%u already\n",
                     blockIndex, bucketindex);
        }
    }
    if (!inBlock && (unsigned int)blocksAgo >= scale) { // Only counts as a failure if not confirmed for entire period
        assert(scale != 0);
        unsigned int periodsAgo = blocksAgo / scale;
        for (size_t i = 0; i < periodsAgo && i < failAvg.size(); i++) {
            failAvg[i][bucketindex]++;
        }
    }
}

bool CBlockPolicyEstimator::removeTx(Txid hash)
{
    LOCK(m_cs_fee_estimator);
    return _removeTx(hash, /*inBlock=*/false);
}

bool CBlockPolicyEstimator::_removeTx(const Txid& hash, bool inBlock)
{
    AssertLockHeld(m_cs_fee_estimator);
    std::map<Txid, TxStatsInfo>::iterator pos = mapMemPoolTxs.find(hash);
    if (pos != mapMemPoolTxs.end()) {
        feeStats->removeTx(pos->second.blockHeight, nBestSeenHeight, pos->second.bucketIndex, inBlock);
        shortStats->removeTx(pos->second.blockHeight, nBestSeenHeight, pos->second.bucketIndex, inBlock);
        longStats->removeTx(pos->second.blockHeight, nBestSeenHeight, pos->second.bucketIndex, inBlock);
        mapMemPoolTxs.erase(hash);
        return true;
    } else {
        return false;
    }
}

CBlockPolicyEstimator::CBlockPolicyEstimator(const fs::path& estimation_filepath, const bool read_stale_estimates)
    : m_estimation_filepath{estimation_filepath}
{
    static_assert(MIN_BUCKET_FEERATE > 0, "Min feerate must be nonzero");
    size_t bucketIndex = 0;

    for (double bucketBoundary = MIN_BUCKET_FEERATE; bucketBoundary <= MAX_BUCKET_FEERATE; bucketBoundary *= FEE_SPACING, bucketIndex++) {
        buckets.push_back(bucketBoundary);
        bucketMap[bucketBoundary] = bucketIndex;
    }
    buckets.push_back(INF_FEERATE);
    bucketMap[INF_FEERATE] = bucketIndex;
    assert(bucketMap.size() == buckets.size());

    feeStats = std::unique_ptr<TxConfirmStats>(new TxConfirmStats(buckets, bucketMap, MED_BLOCK_PERIODS, MED_DECAY, MED_SCALE));
    shortStats = std::unique_ptr<TxConfirmStats>(new TxConfirmStats(buckets, bucketMap, SHORT_BLOCK_PERIODS, SHORT_DECAY, SHORT_SCALE));
    longStats = std::unique_ptr<TxConfirmStats>(new TxConfirmStats(buckets, bucketMap, LONG_BLOCK_PERIODS, LONG_DECAY, LONG_SCALE));

    AutoFile est_file{fsbridge::fopen(m_estimation_filepath, "rb")};

    if (est_file.IsNull()) {
        LogInfo("%s is not found. Continue anyway.", fs::PathToString(m_estimation_filepath));
        return;
    }

    std::chrono::hours file_age = GetFeeEstimatorFileAge();
    if (file_age > MAX_FILE_AGE && !read_stale_estimates) {
        LogWarning("Fee estimation file %s too old (age=%lld > %lld hours) and will not be used to avoid serving stale estimates.", fs::PathToString(m_estimation_filepath), Ticks<std::chrono::hours>(file_age), Ticks<std::chrono::hours>(MAX_FILE_AGE));
        return;
    }

    if (!Read(est_file)) {
        LogWarning("Failed to read fee estimates from %s. Continue anyway.", fs::PathToString(m_estimation_filepath));
    }
}

CBlockPolicyEstimator::~CBlockPolicyEstimator() = default;

void CBlockPolicyEstimator::processTransaction(const NewMempoolTransactionInfo& tx)
{
    LOCK(m_cs_fee_estimator);
    const unsigned int txHeight = tx.info.txHeight;
    const auto& hash = tx.info.m_tx->GetHash();
    if (mapMemPoolTxs.contains(hash)) {
        LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy error mempool tx %s already being tracked\n",
                 hash.ToString());
        return;
    }

    if (txHeight != nBestSeenHeight) {
        // Ignore side chains and re-orgs; assuming they are random they don't
        // affect the estimate.  We'll potentially double count transactions in 1-block reorgs.
        // Ignore txs if BlockPolicyEstimator is not in sync with ActiveChain().Tip().
        // It will be synced next time a block is processed.
        return;
    }
    // This transaction should only count for fee estimation if:
    // - it's not being re-added during a reorg which bypasses typical mempool fee limits
    // - the node is not behind
    // - the transaction is not dependent on any other transactions in the mempool
    // - it's not part of a package.
    const bool validForFeeEstimation = !tx.m_mempool_limit_bypassed && !tx.m_submitted_in_package && tx.m_chainstate_is_current && tx.m_has_no_mempool_parents;

    // Only want to be updating estimates when our blockchain is synced,
    // otherwise we'll miscalculate how many blocks its taking to get included.
    if (!validForFeeEstimation) {
        untrackedTxs++;
        return;
    }
    trackedTxs++;

    // Feerates are stored and reported as BTC-per-kb:
    const CFeeRate feeRate(tx.info.m_fee, tx.info.m_virtual_transaction_size);

    mapMemPoolTxs[hash].blockHeight = txHeight;
    unsigned int bucketIndex = feeStats->NewTx(txHeight, static_cast<double>(feeRate.GetFeePerK()));
    mapMemPoolTxs[hash].bucketIndex = bucketIndex;
    unsigned int bucketIndex2 = shortStats->NewTx(txHeight, static_cast<double>(feeRate.GetFeePerK()));
    assert(bucketIndex == bucketIndex2);
    unsigned int bucketIndex3 = longStats->NewTx(txHeight, static_cast<double>(feeRate.GetFeePerK()));
    assert(bucketIndex == bucketIndex3);
}

bool CBlockPolicyEstimator::processBlockTx(unsigned int nBlockHeight, const RemovedMempoolTransactionInfo& tx)
{
    AssertLockHeld(m_cs_fee_estimator);
    if (!_removeTx(tx.info.m_tx->GetHash(), true)) {
        // This transaction wasn't being tracked for fee estimation
        return false;
    }

    // How many blocks did it take for miners to include this transaction?
    // blocksToConfirm is 1-based, so a transaction included in the earliest
    // possible block has confirmation count of 1
    int blocksToConfirm = nBlockHeight - tx.info.txHeight;
    if (blocksToConfirm <= 0) {
        // This can't happen because we don't process transactions from a block with a height
        // lower than our greatest seen height
        LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy error Transaction had negative blocksToConfirm\n");
        return false;
    }

    // Feerates are stored and reported as BTC-per-kb:
    CFeeRate feeRate(tx.info.m_fee, tx.info.m_virtual_transaction_size);

    feeStats->Record(blocksToConfirm, static_cast<double>(feeRate.GetFeePerK()));
    shortStats->Record(blocksToConfirm, static_cast<double>(feeRate.GetFeePerK()));
    longStats->Record(blocksToConfirm, static_cast<double>(feeRate.GetFeePerK()));
    return true;
}

void CBlockPolicyEstimator::processBlock(const std::vector<RemovedMempoolTransactionInfo>& txs_removed_for_block,
                                         unsigned int nBlockHeight)
{
    LOCK(m_cs_fee_estimator);
    if (nBlockHeight <= nBestSeenHeight) {
        // Ignore side chains and re-orgs; assuming they are random
        // they don't affect the estimate.
        // And if an attacker can re-org the chain at will, then
        // you've got much bigger problems than "attacker can influence
        // transaction fees."
        return;
    }

    // Must update nBestSeenHeight in sync with ClearCurrent so that
    // calls to removeTx (via processBlockTx) correctly calculate age
    // of unconfirmed txs to remove from tracking.
    nBestSeenHeight = nBlockHeight;

    // Update unconfirmed circular buffer
    feeStats->ClearCurrent(nBlockHeight);
    shortStats->ClearCurrent(nBlockHeight);
    longStats->ClearCurrent(nBlockHeight);

    // Decay all exponential averages
    feeStats->UpdateMovingAverages();
    shortStats->UpdateMovingAverages();
    longStats->UpdateMovingAverages();

    unsigned int countedTxs = 0;
    // Update averages with data points from current block
    for (const auto& tx : txs_removed_for_block) {
        if (processBlockTx(nBlockHeight, tx))
            countedTxs++;
    }

    if (firstRecordedHeight == 0 && countedTxs > 0) {
        firstRecordedHeight = nBestSeenHeight;
        LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy first recorded height %u\n", firstRecordedHeight);
    }


    LogDebug(BCLog::ESTIMATEFEE, "Blockpolicy estimates updated by %u of %u block txs, since last block %u of %u tracked, mempool map size %u, max target %u from %s\n",
             countedTxs, txs_removed_for_block.size(), trackedTxs, trackedTxs + untrackedTxs, mapMemPoolTxs.size(),
             MaxUsableEstimate(), HistoricalBlockSpan() > BlockSpan() ? "historical" : "current");

    trackedTxs = 0;
    untrackedTxs = 0;
}

CFeeRate CBlockPolicyEstimator::estimateFee(int confTarget) const
{
    // It's not possible to get reasonable estimates for confTarget of 1
    if (confTarget <= 1)
        return CFeeRate(0);

    return estimateRawFee(confTarget, DOUBLE_SUCCESS_PCT, FeeEstimateHorizon::MED_HALFLIFE);
}

CFeeRate CBlockPolicyEstimator::estimateRawFee(int confTarget, double successThreshold, FeeEstimateHorizon horizon, EstimationResult* result) const
{
    TxConfirmStats* stats = nullptr;
    double sufficientTxs = SUFFICIENT_FEETXS;
    switch (horizon) {
    case FeeEstimateHorizon::SHORT_HALFLIFE: {
        stats = shortStats.get();
        sufficientTxs = SUFFICIENT_TXS_SHORT;
        break;
    }
    case FeeEstimateHorizon::MED_HALFLIFE: {
        stats = feeStats.get();
        break;
    }
    case FeeEstimateHorizon::LONG_HALFLIFE: {
        stats = longStats.get();
        break;
    }
    } // no default case, so the compiler can warn about missing cases
    assert(stats);

    LOCK(m_cs_fee_estimator);
    // Return failure if trying to analyze a target we're not tracking
    if (confTarget <= 0 || (unsigned int)confTarget > stats->GetMaxConfirms())
        return CFeeRate(0);
    if (successThreshold > 1)
        return CFeeRate(0);

    double median = stats->EstimateMedianVal(confTarget, sufficientTxs, successThreshold, nBestSeenHeight, result);

    if (median < 0)
        return CFeeRate(0);

    return CFeeRate(llround(median));
}

unsigned int CBlockPolicyEstimator::HighestTargetTracked(FeeEstimateHorizon horizon) const
{
    LOCK(m_cs_fee_estimator);
    switch (horizon) {
    case FeeEstimateHorizon::SHORT_HALFLIFE: {
        return shortStats->GetMaxConfirms();
    }
    case FeeEstimateHorizon::MED_HALFLIFE: {
        return feeStats->GetMaxConfirms();
    }
    case FeeEstimateHorizon::LONG_HALFLIFE: {
        return longStats->GetMaxConfirms();
    }
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

unsigned int CBlockPolicyEstimator::BlockSpan() const
{
    if (firstRecordedHeight == 0) return 0;
    assert(nBestSeenHeight >= firstRecordedHeight);

    return nBestSeenHeight - firstRecordedHeight;
}

unsigned int CBlockPolicyEstimator::HistoricalBlockSpan() const
{
    if (historicalFirst == 0) return 0;
    assert(historicalBest >= historicalFirst);

    if (nBestSeenHeight - historicalBest > OLDEST_ESTIMATE_HISTORY) return 0;

    return historicalBest - historicalFirst;
}

unsigned int CBlockPolicyEstimator::MaxUsableEstimate() const
{
    // Block spans are divided by 2 to make sure there are enough potential failing data points for the estimate
    return std::min(longStats->GetMaxConfirms(), std::max(BlockSpan(), HistoricalBlockSpan()) / 2);
}

/** Return a fee estimate at the required successThreshold from the shortest
 * time horizon which tracks confirmations up to the desired target.  If
 * checkShorterHorizon is requested, also allow short time horizon estimates
 * for a lower target to reduce the given answer */
CFeeRate CBlockPolicyEstimator::estimateSmartFee(int confTarget, FeeCalculation *feeCalc, bool conservative) const
{
    LOCK(m_cs_fee_estimator);

    FeeCalculation temp_fee_calc;
    if (!feeCalc) feeCalc = &temp_fee_calc;

    feeCalc->desiredTarget = confTarget;
    feeCalc->returnedTarget = confTarget;

    // Return failure if trying to analyze a target we're not tracking
    if (confTarget <= 0 || (unsigned int)confTarget > longStats->GetMaxConfirms()) {
        return CFeeRate(0);  // error condition
    }

    // It's not possible to get reasonable estimates for confTarget of 1
    if (confTarget == 1) confTarget = 2;

    unsigned int maxUsableEstimate = MaxUsableEstimate();
    if ((unsigned int)confTarget > maxUsableEstimate) {
        confTarget = maxUsableEstimate;
    }
    feeCalc->returnedTarget = confTarget;

    if (confTarget <= 1) return CFeeRate(0); // error condition

    const auto best_seen_height = nBestSeenHeight;

    struct Horizon {
        const TxConfirmStats& stats;
        unsigned int scale;
        double sufficient;
        std::map<std::pair<unsigned int, double>, double> cache;
    };
    Horizon short_horizon{*shortStats, SHORT_SCALE, SUFFICIENT_TXS_SHORT, {}};
    Horizon medium_horizon{*feeStats, MED_SCALE, SUFFICIENT_FEETXS, {}};
    Horizon long_horizon{*longStats, LONG_SCALE, SUFFICIENT_FEETXS, {}};

    struct Estimate {
        double median{-1};
        const Horizon* horizon{nullptr};
        unsigned int target{0};
        double threshold{0};
    };
    // Different targets can use the same row. Cache its scalar estimate for
    // each threshold, limiting candidate bucket scans to (12 + 24 + 42) * 3.
    const auto estimate = [&](Horizon& horizon, unsigned int target, double threshold) {
        const unsigned int effective_target = ((target + horizon.scale - 1) / horizon.scale) * horizon.scale;
        auto [it, inserted] = horizon.cache.try_emplace({effective_target, threshold});
        if (inserted) {
            it->second = horizon.stats.EstimateMedianVal(effective_target, horizon.sufficient, threshold, best_seen_height, nullptr);
        }
        return Estimate{it->second, &horizon, effective_target, threshold};
    };
    // Use the shortest horizon which tracks the target, optionally allowing
    // its shorter horizons' maximum targets to lower the estimate.
    const auto combined = [&](unsigned int target, double threshold, bool check_shorter) {
        if (target < 1 || target > long_horizon.stats.GetMaxConfirms()) return Estimate{};
        auto& horizon = target <= short_horizon.stats.GetMaxConfirms() ? short_horizon :
                        target <= medium_horizon.stats.GetMaxConfirms() ? medium_horizon : long_horizon;
        auto result = estimate(horizon, target, threshold);
        if (check_shorter) {
            for (auto* shorter : {&medium_horizon, &short_horizon}) {
                const auto max_target = shorter->stats.GetMaxConfirms();
                if (target <= max_target) continue;
                const auto shorter_estimate = estimate(*shorter, max_target, threshold);
                if (shorter_estimate.median > 0 && (result.median == -1 || shorter_estimate.median < result.median)) {
                    result = shorter_estimate;
                }
            }
        }
        return result;
    };
    // Conservative candidates also require the double-target threshold over
    // every longer horizon, without substituting shorter-horizon estimates.
    const auto conservative_estimate = [&](unsigned int double_target) {
        Estimate result;
        if (double_target <= short_horizon.stats.GetMaxConfirms()) {
            result = estimate(medium_horizon, double_target, DOUBLE_SUCCESS_PCT);
        }
        if (double_target <= medium_horizon.stats.GetMaxConfirms()) {
            const auto longer = estimate(long_horizon, double_target, DOUBLE_SUCCESS_PCT);
            if (longer.median > result.median) result = longer;
        }
        return result;
    };

    Estimate best;
    // Target rows can contain different populations, so complete candidate
    // estimates need not decrease with the target. A valid tighter candidate
    // can satisfy a looser request. Descending order keeps the largest target
    // on ties, and unavailable candidates cannot replace a valid estimate.
    for (int target = confTarget; target >= 2; --target) {
        auto candidate = combined(target / 2, HALF_SUCCESS_PCT, true);
        auto reason = BlockPolicyEstimateReason::HALF_ESTIMATE;
        const auto consider = [&](const Estimate& next, BlockPolicyEstimateReason next_reason) {
            if (next.median > candidate.median) {
                candidate = next;
                reason = next_reason;
            }
        };
        consider(combined(target, SUCCESS_PCT, true), BlockPolicyEstimateReason::FULL_ESTIMATE);
        consider(combined(2 * target, DOUBLE_SUCCESS_PCT, true), BlockPolicyEstimateReason::DOUBLE_ESTIMATE);
        // Complete the economical candidate, including its fallback when no
        // positive estimate is available. Zero is unavailable to selection too.
        if (candidate.median <= 0) {
            consider(conservative_estimate(2 * target), BlockPolicyEstimateReason::CONSERVATIVE);
        }
        if (conservative) {
            // Keep the economical candidate as a floor even when the longer
            // target rows are unavailable. Adding checks can only raise each
            // candidate, so taking the minimum preserves the ordering of modes.
            consider(combined(2 * target, DOUBLE_SUCCESS_PCT, false), BlockPolicyEstimateReason::DOUBLE_ESTIMATE);
            consider(conservative_estimate(2 * target), BlockPolicyEstimateReason::CONSERVATIVE);
        }
        if (target == confTarget || (candidate.median > 0 && (best.median <= 0 || candidate.median < best.median))) {
            best = candidate;
            feeCalc->reason = reason;
            feeCalc->returnedTarget = target;
        }
    }

    // Recompute only the winner's diagnostics instead of caching a full
    // EstimationResult for every row. Keep requested-target diagnostics on failure.
    assert(best.horizon);
    best.horizon->stats.EstimateMedianVal(best.target, best.horizon->sufficient, best.threshold, best_seen_height, &feeCalc->est);
    if (best.median <= 0) return CFeeRate(0); // error condition

    LogDebug(BCLog::ESTIMATEFEE, "estimateSmartFee feerate=%g requested=%d returned=%d reason=%s\n",
             best.median, feeCalc->desiredTarget, feeCalc->returnedTarget, StringForBlockPolicyEstimateReason(feeCalc->reason));

    return CFeeRate(llround(best.median));
}

util::Expected<FeeRateEstimation, FeeRateEstimationError> CBlockPolicyEstimator::EstimateFeeRate(int target, bool conservative) const
{
    FeeCalculation fee_calc;
    CFeeRate feerate{estimateSmartFee(target, &fee_calc, conservative)};
    if (feerate == CFeeRate(0)) {
        return EstimationError(FeeRateEstimatorType::BLOCK_POLICY, fee_calc.returnedTarget, "Insufficient data or no feerate found");
    }
    return FeeRateEstimation{FeeRateEstimatorType::BLOCK_POLICY, feerate.GetFeePerVSize(), fee_calc.returnedTarget};
}

unsigned int CBlockPolicyEstimator::MaximumTarget() const
{
    return HighestTargetTracked(FeeEstimateHorizon::LONG_HALFLIFE);
}

void CBlockPolicyEstimator::Flush() {
    FlushUnconfirmed();
    FlushFeeEstimates();
}

void CBlockPolicyEstimator::FlushFeeEstimates()
{
    if (!m_estimation_filepath.parent_path().empty()) {
        std::error_code error;
        fs::create_directories(m_estimation_filepath.parent_path(), error);
        if (error) {
            LogWarning("Failed to create fee estimates directory %s: %s. Continue anyway.", fs::PathToString(m_estimation_filepath.parent_path()), error.message());
            return;
        }
    }

    AutoFile est_file{fsbridge::fopen(m_estimation_filepath, "wb")};
    if (est_file.IsNull() || !Write(est_file)) {
        LogWarning("Failed to write fee estimates to %s. Continue anyway.", fs::PathToString(m_estimation_filepath));
        (void)est_file.fclose();
        return;
    }
    if (est_file.fclose() != 0) {
        LogWarning("Failed to close fee estimates file %s: %s. Continuing anyway.", fs::PathToString(m_estimation_filepath), SysErrorString(errno));
        return;
    }
    LogDebug(BCLog::ESTIMATEFEE, "Flushed fee estimates to %s.", fs::PathToString(m_estimation_filepath));
}

bool CBlockPolicyEstimator::Write(AutoFile& fileout) const
{
    try {
        LOCK(m_cs_fee_estimator);
        fileout << CURRENT_FEES_FILE_VERSION;
        fileout << nBestSeenHeight;
        if (BlockSpan() > HistoricalBlockSpan()/2) {
            fileout << firstRecordedHeight << nBestSeenHeight;
        }
        else {
            fileout << historicalFirst << historicalBest;
        }
        fileout << Using<VectorFormatter<EncodedDoubleFormatter>>(buckets);
        feeStats->Write(fileout);
        shortStats->Write(fileout);
        longStats->Write(fileout);
    }
    catch (const std::exception&) {
        LogWarning("Unable to write policy estimator data (non-fatal)");
        return false;
    }
    return true;
}

bool CBlockPolicyEstimator::Read(AutoFile& filein)
{
    try {
        LOCK(m_cs_fee_estimator);
        int nVersionRequired;
        filein >> nVersionRequired;
        if (nVersionRequired > CURRENT_FEES_FILE_VERSION) {
            throw std::runtime_error{strprintf("File version (%d) too high to be read.", nVersionRequired)};
        }
        if (nVersionRequired < CURRENT_FEES_FILE_VERSION) {
            throw std::runtime_error{strprintf("File version (%d) incompatible: Too old to be read", nVersionRequired)};
        }

        // Read fee estimates file into temporary variables so existing data
        // structures aren't corrupted if there is an exception.
        unsigned int nFileBestSeenHeight;
        filein >> nFileBestSeenHeight;

        // nVersionRequired == CURRENT_FEES_FILE_VERSION
        unsigned int nFileHistoricalFirst, nFileHistoricalBest;
        filein >> nFileHistoricalFirst >> nFileHistoricalBest;
        if (nFileHistoricalFirst > nFileHistoricalBest || nFileHistoricalBest > nFileBestSeenHeight) {
            throw std::runtime_error("Corrupt estimates file. Historical block range for estimates is invalid");
        }
        std::vector<double> fileBuckets;
        filein >> Using<VectorFormatter<EncodedDoubleFormatter>>(fileBuckets);
        size_t numBuckets = fileBuckets.size();
        if (numBuckets <= 1 || numBuckets > 1000) {
            throw std::runtime_error("Corrupt estimates file. Must have between 2 and 1000 feerate buckets");
        }

        std::unique_ptr<TxConfirmStats> fileFeeStats(new TxConfirmStats(buckets, bucketMap, MED_BLOCK_PERIODS, MED_DECAY, MED_SCALE));
        std::unique_ptr<TxConfirmStats> fileShortStats(new TxConfirmStats(buckets, bucketMap, SHORT_BLOCK_PERIODS, SHORT_DECAY, SHORT_SCALE));
        std::unique_ptr<TxConfirmStats> fileLongStats(new TxConfirmStats(buckets, bucketMap, LONG_BLOCK_PERIODS, LONG_DECAY, LONG_SCALE));
        fileFeeStats->Read(filein, numBuckets);
        fileShortStats->Read(filein, numBuckets);
        fileLongStats->Read(filein, numBuckets);

        // Fee estimates file parsed correctly
        // Copy buckets from file and refresh our bucketmap
        buckets = fileBuckets;
        bucketMap.clear();
        for (unsigned int i = 0; i < buckets.size(); i++) {
            bucketMap[buckets[i]] = i;
        }

        // Destroy old TxConfirmStats and point to new ones that already reference buckets and bucketMap
        feeStats = std::move(fileFeeStats);
        shortStats = std::move(fileShortStats);
        longStats = std::move(fileLongStats);

        nBestSeenHeight = nFileBestSeenHeight;
        historicalFirst = nFileHistoricalFirst;
        historicalBest = nFileHistoricalBest;
    }
    catch (const std::exception& e) {
        LogWarning("Unable to read policy estimator data (non-fatal): %s", e.what());
        return false;
    }
    return true;
}

void CBlockPolicyEstimator::FlushUnconfirmed()
{
    const auto startclear{SteadyClock::now()};
    LOCK(m_cs_fee_estimator);
    size_t num_entries = mapMemPoolTxs.size();
    // Remove every entry in mapMemPoolTxs
    while (!mapMemPoolTxs.empty()) {
        auto mi = mapMemPoolTxs.begin();
        _removeTx(mi->first, false); // this calls erase() on mapMemPoolTxs
    }
    const auto endclear{SteadyClock::now()};
    LogDebug(BCLog::ESTIMATEFEE, "Recorded %u unconfirmed txs from mempool in %.3fs\n", num_entries, Ticks<SecondsDouble>(endclear - startclear));
}

std::chrono::hours CBlockPolicyEstimator::GetFeeEstimatorFileAge()
{
    auto file_time{fs::last_write_time(m_estimation_filepath)};
    auto now{fs::file_time_type::clock::now()};
    return std::chrono::duration_cast<std::chrono::hours>(now - file_time);
}

static std::set<double> MakeFeeSet(const CFeeRate& min_incremental_fee,
                                   double max_filter_fee_rate,
                                   double fee_filter_spacing)
{
    std::set<double> fee_set;

    const CAmount min_fee_limit{std::max(CAmount(1), min_incremental_fee.GetFeePerK() / 2)};
    fee_set.insert(0);
    for (double bucket_boundary = min_fee_limit;
         bucket_boundary <= max_filter_fee_rate;
         bucket_boundary *= fee_filter_spacing) {

        fee_set.insert(bucket_boundary);
    }

    return fee_set;
}

FeeFilterRounder::FeeFilterRounder(const CFeeRate& minIncrementalFee, FastRandomContext& rng)
    : m_fee_set{MakeFeeSet(minIncrementalFee, MAX_FILTER_FEERATE, FEE_FILTER_SPACING)},
      insecure_rand{rng}
{
}

CAmount FeeFilterRounder::round(CAmount currentMinFee)
{
    AssertLockNotHeld(m_insecure_rand_mutex);
    std::set<double>::iterator it = m_fee_set.lower_bound(currentMinFee);
    if (it == m_fee_set.end() ||
        (it != m_fee_set.begin() &&
         WITH_LOCK(m_insecure_rand_mutex, return insecure_rand.rand32()) % 3 != 0)) {
        --it;
    }
    return static_cast<CAmount>(*it);
}
