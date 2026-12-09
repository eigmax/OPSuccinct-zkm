// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {NativeFieldArithmetic as N} from "../src/NativeFieldArithmetic.sol";
import {KoalaBear as F} from "../src/KoalaBear.sol";

contract NativeFieldArithmeticTest {
    uint256 constant P = 0x7f000001;
    uint256 constant ONES = 0x100000001000000010000000100000001;
    // The largest multiplicand lane wideTimes admits: 1.25p-1.
    uint256 constant LOOSE = (5 * P) / 4 - 1;

    function normal(uint256 value) private pure returns (uint256 out) {
        for (uint256 i; i < 5; ++i) {
            out |= (uint256(uint32(value >> (32 * i))) % P) << (32 * i);
        }
    }

    /// Wide encoding of arbitrary lanes below 2^51 (not necessarily reduced).
    function wide(uint256[5] memory lanes) private pure returns (uint256 out) {
        for (uint256 i; i < 5; ++i) {
            out |= lanes[i] << (51 * i);
        }
    }

    function reduced(uint256[5] memory lanes) private pure returns (uint256 out) {
        for (uint256 i; i < 5; ++i) {
            out |= (lanes[i] % P) << (32 * i);
        }
    }

    function check(uint256 a, uint256 b) private pure {
        uint256 sum = F.add(a, b);
        uint256 difference = F.sub(a, b);
        uint256 product = F.mul(a, b);
        require(N.add(a, b) == sum, "packed sum mismatch");
        require(N.sub(a, b) == difference, "packed difference mismatch");
        require(N.mul(a, b) == product, "packed product mismatch");
        uint256 wa = N.toWide(a);
        uint256 wb = N.toWide(b);
        require(N.fromWide(wa) == a && N.fromWide(wb) == b, "wide round trip");
        require(N.fromWide(N.wideAdd(wa, wb)) == sum, "wide sum mismatch");
        require(N.fromWide(N.wideSub(wa, wb)) == difference, "wide difference mismatch");
        require(N.fromWide(N.wideMul(wa, wb)) == product, "wide product mismatch");
        uint256 scalar = uint32(b);
        require(N.fromWide(N.wideMulBase(wa, scalar)) == F.scale(a, scalar), "wide scale mismatch");
    }

    function testFuzzArithmeticMatchesReference(uint256 a, uint256 b) public pure {
        check(normal(a), normal(b));
    }

    function testFuzzIdentitiesAndZero(uint256 a) public pure {
        uint256 x = normal(a);
        require(N.mul(x, 1) == x && N.mul(1, x) == x, "identity mismatch");
        require(N.mul(x, 0) == 0 && N.mul(0, x) == 0, "zero mismatch");
        uint256 w = N.toWide(x);
        require(N.wideMul(w, 1) == w && N.wideMul(1, w) == w && N.wideMul(w, 0) == 0, "wide identity mismatch");
    }

    /// The fifth lane and every pair of lanes, at the extreme values.
    function testLaneBoundaries() public pure {
        uint256[8] memory edges = [uint256(0), 1, P / 2, P / 2 + 1, 0x00ffffff, P - 2, P - 1, 0x01000000];
        for (uint256 i; i < edges.length; ++i) {
            for (uint256 j; j < edges.length; ++j) {
                check(edges[i] * ONES, edges[j] * ONES);
                for (uint256 x; x < 5; ++x) {
                    for (uint256 y; y < 5; ++y) {
                        check(edges[i] << (32 * x), edges[j] << (32 * y));
                    }
                    // One lane differs from an otherwise maximal operand.
                    uint256 mixed = ((P - 1) * ONES) & ~(uint256(0xffffffff) << (32 * x)) | (edges[i] << (32 * x));
                    check(mixed, edges[j] * ONES);
                    check(edges[j] * ONES, mixed);
                }
            }
        }
    }

    /// wideTimes admits an unreduced left operand (lanes < 2^32) and a right
    /// operand with lanes < 1.25p. All-maximal lanes reach the stated bounds.
    function testWideProductAtOperandBounds() public pure {
        uint256[4] memory lefts = [uint256(0xffffffff), 2 * P - 1, P, 0xffff0000];
        uint256[3] memory rights = [LOOSE, P - 1, P];
        for (uint256 i; i < lefts.length; ++i) {
            for (uint256 j; j < rights.length; ++j) {
                uint256[5] memory a = [lefts[i], lefts[i], lefts[i], lefts[i], lefts[i]];
                uint256[5] memory b = [rights[j], rights[j], rights[j], rights[j], rights[j]];
                require(
                    N.fromWide(N.wideMul(wide(a), wide(b))) == F.mul(reduced(a), reduced(b)), "maximal wide product"
                );
                for (uint256 x; x < 5; ++x) {
                    for (uint256 y; y < 5; ++y) {
                        uint256[5] memory c;
                        uint256[5] memory d;
                        c[x] = lefts[i];
                        d[y] = rights[j];
                        require(
                            N.fromWide(N.wideMul(wide(c), wide(d))) == F.mul(reduced(c), reduced(d)),
                            "bounded basis product"
                        );
                        require(
                            N.fromWide(N.wideMul(wide(a), wide(d))) == F.mul(reduced(a), reduced(d)),
                            "bounded mixed product"
                        );
                    }
                }
                require(
                    N.fromWide(N.wideMulBase(wide(a), P - 1)) == F.scale(reduced(a), P - 1), "maximal wide scale"
                );
            }
        }
    }

    function testFuzzWideProductWithUnreducedOperands(uint256 a, uint256 b) public pure {
        uint256[5] memory x;
        uint256[5] memory y;
        for (uint256 i; i < 5; ++i) {
            x[i] = uint32(a >> (32 * i));
            y[i] = uint256(uint32(b >> (32 * i))) % (LOOSE + 1);
        }
        require(N.fromWide(N.wideMul(wide(x), wide(y))) == F.mul(reduced(x), reduced(y)), "unreduced wide product");
        uint256 scalar = uint256(uint32(b >> 200)) % P;
        require(N.fromWide(N.wideMulBase(wide(x), scalar)) == F.scale(reduced(x), scalar), "unreduced wide scale");
    }

    function testFuzzWideReduce(uint256 a) public pure {
        uint256[5] memory x;
        for (uint256 i; i < 5; ++i) {
            x[i] = uint256(uint32(a >> (32 * i))) % (2 * P);
        }
        require(N.fromWide(N.wideNormalize(wide(x))) == reduced(x), "wide reduction");
        uint256[5] memory top = [2 * P - 1, P, P - 1, 0, 2 * P - 1];
        require(N.fromWide(N.wideNormalize(wide(top))) == reduced(top), "wide reduction edges");
    }
}
