// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/coins.h>

#include <coins.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/random.h>
#include <uint256.h>

#include <cstdint>
#include <utility>

COutPoint AddTestCoin(FastRandomContext& rng, CCoinsViewCache& coins_view)
{
    COutPoint outpoint{Txid::FromUint256(rng.rand256()), /*nIn=*/0};
    const CAmount value{RandMoney(rng)};
    CScript script;
    script.assign(uint32_t{56}, 1);
    Coin new_coin{CTxOut{value, script}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false};
    coins_view.AddCoin(outpoint, std::move(new_coin), /*possible_overwrite=*/false);

    return outpoint;
};
