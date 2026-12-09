// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KoalaBear as F} from "./KoalaBear.sol";
import {NativeFieldArithmetic as N} from "./NativeFieldArithmetic.sol";

/// Private native-call cache, populated from the entry's validated raw proof.
/// Range descriptors are trusted generated constants: BE32 first field, BE16
/// number of consecutive E5 operands (five fields each). Each value occupies
/// one word in the kernels' wide encoding (lane i at bit 51*i). The original
/// packet is never overwritten.
library NativeProofCache {
    error InvalidProofCache();

    function populate(bytes memory context, uint256 packetOffset, uint256 fields, bytes memory ranges) internal pure {
        if (packetOffset < 32 || packetOffset > context.length || ranges.length % 6 != 0) revert InvalidProofCache();
        uint256 packetLength;
        assembly ("memory-safe") { packetLength := mload(add(context, packetOffset)) }
        if (packetLength > context.length - packetOffset || packetLength < 38 || fields > (packetLength - 38) / 4) {
            revert InvalidProofCache();
        }
        uint256 proof;
        uint256 dst;
        uint256 cacheEnd;
        assembly ("memory-safe") {
            proof := add(add(context, 32), packetOffset)
            dst := add(proof, packetLength)
            cacheEnd := add(add(context, 32), mload(context))
        }
        for (uint256 at; at < ranges.length; at += 6) {
            uint256 descriptor;
            assembly ("memory-safe") { descriptor := mload(add(add(ranges, 32), at)) }
            uint256 first = descriptor >> 224;
            uint256 count = (descriptor >> 208) & 0xffff;
            if (count == 0 || first > fields || count > (fields - first) / 5 || count > (cacheEnd - dst) / 32) {
                revert InvalidProofCache();
            }
            uint256 src = proof + 38 + 4 * first;
            for (uint256 i; i < count; ++i) {
                uint256 word;
                assembly ("memory-safe") { word := mload(src) }
                // The 20 leading bytes are five LE32 lanes; toWide drops the rest.
                uint256 value = N.toWide(F.reverse(word));
                assembly ("memory-safe") { mstore(dst, value) }
                src += 20;
                dst += 32;
            }
        }
        if (dst != cacheEnd) revert InvalidProofCache();
    }
}
