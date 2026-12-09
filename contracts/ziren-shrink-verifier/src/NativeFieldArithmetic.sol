// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// KoalaBear E5 = F[X]/(X^5+X^2-1) arithmetic for the native kernels.
///
/// Two encodings of one element c0..c4 are used:
///   packed: lane i at bit 32*i (the canonical form of every interface);
///   wide:   lane i at bit 51*i (private to a kernel or a module loop).
/// A base-field value is the same word in both. Each Yul function below
/// appears exactly once; the native compiler copies them by name.
library NativeFieldArithmetic {
    function add(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(0, left, right);
    }

    function sub(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(1, left, right);
    }

    function mul(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(2, left, right);
    }

    function toWide(uint256 value) internal pure returns (uint256) {
        return run(3, value, 0);
    }

    function fromWide(uint256 value) internal pure returns (uint256) {
        return run(4, value, 0);
    }

    function wideAdd(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(5, left, right);
    }

    function wideSub(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(6, left, right);
    }

    function wideMul(uint256 left, uint256 right) internal pure returns (uint256) {
        return run(7, left, right);
    }

    function wideMulBase(uint256 left, uint256 scalar) internal pure returns (uint256) {
        return run(8, left, scalar);
    }

    function wideNormalize(uint256 value) internal pure returns (uint256) {
        return run(9, value, 0);
    }

    function run(uint256 operation, uint256 left, uint256 right) private pure returns (uint256 out) {
        assembly ("memory-safe") {
            // Packed canonical operands. Each lane sum is < 2p < 2^32, so the
            // packed addition has no lane carry. s_i+(2^31-p) < 2^32 as well:
            // its bit 31 is set exactly when s_i >= p.
            function plus(lhs, rhs) -> res {
                let laneSum := add(lhs, rhs)
                let laneFlags :=
                    and(
                        add(laneSum, 0xffffff00ffffff00ffffff00ffffff00ffffff),
                        0x8000000080000000800000008000000080000000
                    )
                res := sub(laneSum, mul(shr(31, laneFlags), 0x7f000001))
            }
            // a_i+p-b_i is in [1,2p-1]: neither a carry nor a borrow.
            function minus(lhs, rhs) -> res {
                let laneSum := sub(add(lhs, 0x7f0000017f0000017f0000017f0000017f000001), rhs)
                let laneFlags :=
                    and(
                        add(laneSum, 0xffffff00ffffff00ffffff00ffffff00ffffff),
                        0x8000000080000000800000008000000080000000
                    )
                res := sub(laneSum, mul(shr(31, laneFlags), 0x7f000001))
            }
            // Packed -> wide. Bits above the fifth lane are dropped.
            function spread(lhs) -> res {
                res := or(
                    or(and(lhs, 0xffffffff), shl(19, and(lhs, 0xffffffff00000000))),
                    or(
                        or(
                            shl(38, and(lhs, 0xffffffff0000000000000000)),
                            shl(57, and(lhs, 0xffffffff000000000000000000000000))
                        ),
                        shl(76, and(lhs, 0xffffffff00000000000000000000000000000000))
                    )
                )
            }
            // Wide -> packed. Every wide lane must be below 2^32.
            function compress(lhs) -> res {
                res := or(
                    or(and(lhs, 0xffffffff), and(shr(19, lhs), 0xffffffff00000000)),
                    or(
                        or(
                            and(shr(38, lhs), 0xffffffff0000000000000000),
                            and(shr(57, lhs), 0xffffffff000000000000000000000000)
                        ),
                        and(shr(76, lhs), 0xffffffff00000000000000000000000000000000)
                    )
                )
            }
            // Same lane reasoning as plus/minus at radix 2^51. Operands are
            // wide canonical; the result is wide canonical.
            function widePlus(lhs, rhs) -> res {
                let laneSum := add(lhs, rhs)
                let laneFlags :=
                    and(
                        add(laneSum, 0xffffff0000001fffffe0000003fffffc0000007fffff8000000ffffff),
                        0x80000000000010000000000002000000000000400000000000080000000
                    )
                res := sub(laneSum, mul(shr(31, laneFlags), 0x7f000001))
            }
            function wideMinus(lhs, rhs) -> res {
                let laneSum := sub(add(lhs, 0x7f00000100000fe00000200001fc00000400003f800000800007f000001), rhs)
                let laneFlags :=
                    and(
                        add(laneSum, 0xffffff0000001fffffe0000003fffffc0000007fffff8000000ffffff),
                        0x80000000000010000000000002000000000000400000000000080000000
                    )
                res := sub(laneSum, mul(shr(31, laneFlags), 0x7f000001))
            }
            // Wide lanes below 2p -> wide canonical.
            function wideReduce(lhs) -> res {
                let laneFlags :=
                    and(
                        add(lhs, 0xffffff0000001fffffe0000003fffffc0000007fffff8000000ffffff),
                        0x80000000000010000000000002000000000000400000000000080000000
                    )
                res := sub(lhs, mul(shr(31, laneFlags), 0x7f000001))
            }
            // Product in F[X]/(X^5+X^2-1) by Kronecker substitution X=B=2^51.
            // MULMOD by m=B^5+B^2-1 applies X^5=1-X^2 to the integer product:
            // the residue is r0+r1*B+..+r4*B^4 with r0=c0+c5-c8, r1=c1+c6,
            // r2=c2-c5+c7+c8, r3=c3-c6+c8, r4=c4-c7 for the convolution c.
            //
            // Preconditions: every lane of a < 2^32, every lane of b < 1.25p.
            // a is split in 16-bit halves, so one convolution term is below
            // T=(2^16-1)(1.25p-1) < 2^47.31. A lane holds at most 6 positive
            // and 4 negative terms. The offset adds k*p >= 4T to every lane
            // (k=0x4fffb), hence each lane of offset+residue is in
            // [0, 6T+k*p] with 6T+k*p < 0.776*2^51. That integer is below
            // B^5 <= m, so ADDMOD returns exactly those five digits.
            //
            // Lane reduction v -> v-q*p with q=((v>>17)*(2^14+2^7+1))>>28:
            // (v>>17) < 2^34 and its product < 2^48.01 stay inside the lane;
            // q <= floor(v/p) and v/p-q < 1.51 for v < 2^51, so the lane ends
            // in [0, 1.51p). The packed q*p may carry between lanes; the
            // subtraction is exact because every lane difference is >= 0.
            // Recombination: low+(high<<16) < 0.776*2^51+1.51p*2^16 < 2^51.
            function wideTimes(lhs, rhs) -> res {
                let modulus := 0x800000000000000000000000000000000000003fffffffffffffffffffffffff
                let halfMask := 0xffff000000001fffe000000003fffc000000007fff800000000ffff
                let laneOffset := 0x27afd8504fffb4f5fb0a09fff69ebf61413ffed3d7ec2827ffda7afd8504fffb
                let topMask := 0x3ffffffff00007fffffffe0000ffffffffc0001ffffffff80003ffffffff
                let quotientMask := 0x1fffff00000003ffffe00000007ffffc0000000fffff80000001fffff
                let upper := addmod(mulmod(and(shr(16, lhs), halfMask), rhs, modulus), laneOffset, modulus)
                res := addmod(mulmod(and(lhs, halfMask), rhs, modulus), laneOffset, modulus)
                upper := sub(
                    upper,
                    mul(and(shr(28, mul(and(shr(17, upper), topMask), 0x4081)), quotientMask), 0x7f000001)
                )
                res := add(res, shl(16, upper))
                res := sub(res, mul(and(shr(28, mul(and(shr(17, res), topMask), 0x4081)), quotientMask), 0x7f000001))
                res := sub(
                    res,
                    mul(
                        shr(
                            31,
                            and(
                                add(res, 0xffffff0000001fffffe0000003fffffc0000007fffff8000000ffffff),
                                0x80000000000010000000000002000000000000400000000000080000000
                            )
                        ),
                        0x7f000001
                    )
                )
            }
            // Wide a (lanes < 2^32) times a canonical base scalar s. Each
            // half product lane is below 2^16*p < 2^47; the reduction and the
            // recombination bounds of wideTimes apply unchanged.
            function wideScale(lhs, rhs) -> res {
                let halfMask := 0xffff000000001fffe000000003fffc000000007fff800000000ffff
                let topMask := 0x3ffffffff00007fffffffe0000ffffffffc0001ffffffff80003ffffffff
                let quotientMask := 0x1fffff00000003ffffe00000007ffffc0000000fffff80000001fffff
                let upper := mul(and(shr(16, lhs), halfMask), rhs)
                upper := sub(
                    upper,
                    mul(and(shr(28, mul(and(shr(17, upper), topMask), 0x4081)), quotientMask), 0x7f000001)
                )
                res := add(mul(and(lhs, halfMask), rhs), shl(16, upper))
                res := sub(res, mul(and(shr(28, mul(and(shr(17, res), topMask), 0x4081)), quotientMask), 0x7f000001))
                res := sub(
                    res,
                    mul(
                        shr(
                            31,
                            and(
                                add(res, 0xffffff0000001fffffe0000003fffffc0000007fffff8000000ffffff),
                                0x80000000000010000000000002000000000000400000000000080000000
                            )
                        ),
                        0x7f000001
                    )
                )
            }
            // Packed canonical operands and result.
            function times(lhs, rhs) -> res {
                res := compress(wideTimes(spread(lhs), spread(rhs)))
            }
            switch operation
            case 0 { out := plus(left, right) }
            case 1 { out := minus(left, right) }
            case 2 { out := times(left, right) }
            case 3 { out := spread(left) }
            case 4 { out := compress(left) }
            case 5 { out := widePlus(left, right) }
            case 6 { out := wideMinus(left, right) }
            case 7 { out := wideTimes(left, right) }
            case 8 { out := wideScale(left, right) }
            default { out := wideReduce(left) }
        }
    }
}
