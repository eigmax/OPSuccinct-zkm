// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// Canonical KoalaBear arithmetic. E5 uses five 32-bit lanes, low lane first,
/// in the native basis F[X]/(X^5+X^2-1). No Montgomery values enter this API.
library KoalaBear {
    uint256 internal constant P = 0x7f000001;
    error InvalidField();
    error DivisionByZero();

    function canonical(uint256 a) internal pure returns (bool) {
        return a >> 160 == 0 && uint32(a) < P && uint32(a >> 32) < P && uint32(a >> 64) < P && uint32(a >> 96) < P
            && uint32(a >> 128) < P;
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            c := or(
                or(
                    or(mod(add(and(a, m), and(b, m)), p), shl(32, mod(add(and(shr(32, a), m), and(shr(32, b), m)), p))),
                    or(
                        shl(64, mod(add(and(shr(64, a), m), and(shr(64, b), m)), p)),
                        shl(96, mod(add(and(shr(96, a), m), and(shr(96, b), m)), p))
                    )
                ),
                shl(128, mod(add(and(shr(128, a), m), and(shr(128, b), m)), p))
            )
        }
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            c := or(
                or(
                    or(
                        mod(sub(add(and(a, m), p), and(b, m)), p),
                        shl(32, mod(sub(add(and(shr(32, a), m), p), and(shr(32, b), m)), p))
                    ),
                    or(
                        shl(64, mod(sub(add(and(shr(64, a), m), p), and(shr(64, b), m)), p)),
                        shl(96, mod(sub(add(and(shr(96, a), m), p), and(shr(96, b), m)), p))
                    )
                ),
                shl(128, mod(sub(add(and(shr(128, a), m), p), and(shr(128, b), m)), p))
            )
        }
    }

    /// Schoolbook product c0..c8 reduced by X^5 = 1-X^2: r0=c0+c5-c8,
    /// r1=c1+c6, r2=c2-c5+c7+c8, r3=c3-c6+c8, r4=c4-c7. Every partial product
    /// is below p^2 < 2^62; a multiple of p^2 covering the subtracted terms
    /// keeps each lane nonnegative before reduction.
    function mul(uint256 a, uint256 b) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let pp := mul(p, p)
            let m := 0xffffffff
            let a0 := and(a, m)
            let a1 := and(shr(32, a), m)
            let a2 := and(shr(64, a), m)
            let a3 := and(shr(96, a), m)
            let a4 := and(shr(128, a), m)
            let b0 := and(b, m)
            let b1 := and(shr(32, b), m)
            let b2 := and(shr(64, b), m)
            let b3 := and(shr(96, b), m)
            let b4 := and(shr(128, b), m)
            let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
            let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
            let c7 := add(mul(a3, b4), mul(a4, b3))
            let c8 := mul(a4, b4)
            let r0 := mod(sub(add(add(mul(a0, b0), c5), pp), c8), p)
            let r1 := mod(add(add(mul(a0, b1), mul(a1, b0)), c6), p)
            let r2 :=
                mod(sub(add(add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), add(c7, c8)), mul(4, pp)), c5), p)
            let r3 :=
                mod(
                    sub(
                        add(add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), c8), mul(3, pp)),
                        c6
                    ),
                    p
                )
            let r4 :=
                mod(
                    sub(
                        add(
                            add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))), mul(a4, b0)),
                            mul(2, pp)
                        ),
                        c7
                    ),
                    p
                )
            c := or(or(or(r0, shl(32, r1)), or(shl(64, r2), shl(96, r3))), shl(128, r4))
        }
    }

    /// Multiply an extension by a canonical base-field scalar.
    function scale(uint256 a, uint256 b) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            c := or(
                or(
                    or(mod(mul(and(a, m), b), p), shl(32, mod(mul(and(shr(32, a), m), b), p))),
                    or(shl(64, mod(mul(and(shr(64, a), m), b), p)), shl(96, mod(mul(and(shr(96, a), m), b), p)))
                ),
                shl(128, mod(mul(and(shr(128, a), m), b), p))
            )
        }
    }

    function pow(uint256 a, uint256 n) internal pure returns (uint256 r) {
        r = 1;
        while (n != 0) {
            if (n & 1 != 0) r = mul(r, a);
            n >>= 1;
            if (n != 0) a = mul(a, a);
        }
    }

    /// The Frobenius map a -> a^p. It is linear over the base field; row i of
    /// the matrix below is X^(i*p) in the native basis (row 0 is 1).
    function frobenius(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let a1 := and(shr(32, a), m)
            let a2 := and(shr(64, a), m)
            let a3 := and(shr(96, a), m)
            let a4 := and(shr(128, a), m)
            let r0 :=
                mod(
                    add(
                        add(and(a, m), mul(a1, 0x5df5feeb)),
                        add(add(mul(a2, 0x64280990), mul(a3, 0x1a4ca5a4)), mul(a4, 0x5153c3c1))
                    ),
                    p
                )
            let r1 :=
                mod(add(add(mul(a1, 0x45ecc3a0), mul(a2, 0x151662)), add(mul(a3, 0x1342862e), mul(a4, 0x443b54a6))), p)
            let r2 :=
                mod(
                    add(add(mul(a1, 0x5d70a179), mul(a2, 0x24abc758)), add(mul(a3, 0x2a053dae), mul(a4, 0x77b5ff2f))),
                    p
                )
            let r3 :=
                mod(add(add(mul(a1, 0x47ef5387), mul(a2, 0x5242ba9a)), add(mul(a3, 0x562a6968), mul(a4, 0x88b9b96))), p)
            let r4 :=
                mod(add(add(mul(a1, 0x250cf2), mul(a2, 0x119bee90)), add(mul(a3, 0x1e02e144), mul(a4, 0x3d3d0ba1))), p)
            r := or(or(or(r0, shl(32, r1)), or(shl(64, r2), shl(96, r3))), shl(128, r4))
        }
    }

    /// 1/a = a^(p+p^2+p^3+p^4) / N(a), with the norm N(a) = a^(1+p+p^2+p^3+p^4)
    /// in the base field: four Frobenius maps, three products, one base inverse.
    function inv(uint256 a) internal pure returns (uint256 r) {
        if (a == 0) revert DivisionByZero();
        uint256 f = frobenius(a);
        f = mul(f, frobenius(f)); // a^(p+p^2)
        f = mul(f, frobenius(frobenius(f))); // a^(p+p^2+p^3+p^4)
        uint256 norm = mul(a, f);
        // A nonzero canonical element has a nonzero base-field norm; anything
        // else (noncanonical input) is refused rather than inverted wrongly.
        if (norm == 0 || norm >= P) revert DivisionByZero();
        return scale(f, basePow(norm, P - 2));
    }

    function eq(uint256[] memory a, uint256[] memory b) internal pure returns (uint256 r) {
        require(a.length == b.length, "eq length");
        r = 1;
        for (uint256 i; i < a.length; ++i) {
            r = mul(r, add(mul(a[i], b[i]), mul(sub(1, a[i]), sub(1, b[i]))));
        }
    }

    /// Native Mle::eval_at fixes LSB variables first: adjacent cells are folded.
    function mle(uint256[] memory values, uint256[] memory point) internal pure returns (uint256) {
        require(values.length == 1 << point.length, "MLE shape");
        uint256[] memory row = new uint256[](values.length);
        for (uint256 i; i < values.length; ++i) {
            row[i] = values[i];
        }
        uint256 n = row.length;
        for (uint256 j; j < point.length; ++j) {
            n >>= 1;
            for (uint256 i; i < n; ++i) {
                row[i] = add(row[2 * i], mul(point[j], sub(row[2 * i + 1], row[2 * i])));
            }
        }
        return row[0];
    }

    function mono(uint256[] memory values, uint256[] memory point) internal pure returns (uint256 r) {
        require(values.length == 1 << point.length, "monomial shape");
        uint256[] memory row = new uint256[](values.length);
        for (uint256 i; i < values.length; ++i) {
            row[i] = values[i];
        }
        uint256 n = row.length;
        for (uint256 j; j < point.length; ++j) {
            n >>= 1;
            for (uint256 i; i < n; ++i) {
                row[i] = add(row[2 * i], mul(point[j], row[2 * i + 1]));
            }
        }
        return row[0];
    }

    /// Evaluate E5 coefficients at a base-field x. Lanes 0..3 use radix-64
    /// lanes of one word and lane 4 a second word. Each lane before reduction
    /// is <= (p-1)^2+(p-1) < 2^62, so no carry crosses a 64-bit lane and the
    /// four-lane product fits 256 bits.
    function hornerBase(uint256[] memory coefficients, uint256 x) internal pure returns (uint256 out) {
        require(coefficients.length != 0 && x < P, "base polynomial");
        assembly ("memory-safe") {
            let p := 0x7f000001
            let mask := 0xffffffff
            let wideMask := 0xffffffffffffffff
            let start := add(coefficients, 32)
            let src := add(start, mul(mload(coefficients), 32))
            let acc := 0
            let top := 0
            for {} gt(src, start) {} {
                src := sub(src, 32)
                let v := mload(src)
                let spread :=
                    or(
                        or(and(v, mask), shl(64, and(shr(32, v), mask))),
                        or(shl(128, and(shr(64, v), mask)), shl(192, and(shr(96, v), mask)))
                    )
                let product := add(mul(acc, x), spread)
                acc := or(
                    or(mod(and(product, wideMask), p), shl(64, mod(and(shr(64, product), wideMask), p))),
                    or(shl(128, mod(and(shr(128, product), wideMask), p)), shl(192, mod(shr(192, product), p)))
                )
                top := mod(add(mul(top, x), and(shr(128, v), mask)), p)
            }
            out := or(
                or(
                    or(and(acc, mask), shl(32, and(shr(64, acc), mask))),
                    or(shl(64, and(shr(128, acc), mask)), shl(96, shr(192, acc)))
                ),
                shl(128, top)
            )
        }
    }

    /// Add `weight * inputs[i]` to canonical extension accumulators in place.
    /// inputs are canonical base fields; each unreduced lane is below p^2.
    function accumulateBaseRow(uint256[] memory values, uint256[] memory inputs, uint256 weight) internal pure {
        require(values.length == inputs.length, "base row shape");
        assembly ("memory-safe") {
            let modulus := 0x7f000001
            let mask := 0xffffffff
            let w0 := and(weight, mask)
            let w1 := and(shr(32, weight), mask)
            let w2 := and(shr(64, weight), mask)
            let w3 := and(shr(96, weight), mask)
            let w4 := and(shr(128, weight), mask)
            let dst := add(values, 32)
            let src := add(inputs, 32)
            let end := add(dst, mul(mload(values), 32))
            for {} lt(dst, end) {
                dst := add(dst, 32)
                src := add(src, 32)
            } {
                let x := mload(src)
                let acc := mload(dst)
                let c0 := mod(add(and(acc, mask), mul(w0, x)), modulus)
                let c1 := mod(add(and(shr(32, acc), mask), mul(w1, x)), modulus)
                let c2 := mod(add(and(shr(64, acc), mask), mul(w2, x)), modulus)
                let c3 := mod(add(and(shr(96, acc), mask), mul(w3, x)), modulus)
                let c4 := mod(add(shr(128, acc), mul(w4, x)), modulus)
                mstore(dst, or(or(or(c0, shl(32, c1)), or(shl(64, c2), shl(96, c3))), shl(128, c4)))
            }
        }
    }

    /// Same fused accumulation, reading base words directly from a LE32 view.
    function accumulatePackedBaseRow(uint256[] memory values, bytes memory source, uint256 offset, uint256 weight)
        internal
        pure
    {
        require(offset + 4 * values.length <= source.length, "packed row bounds");
        assembly ("memory-safe") {
            let p := 0x7f000001
            let mask := 0xffffffff
            let w0 := and(weight, mask)
            let w1 := and(shr(32, weight), mask)
            let w2 := and(shr(64, weight), mask)
            let w3 := and(shr(96, weight), mask)
            let w4 := and(shr(128, weight), mask)
            let dst := add(values, 32)
            let src := add(add(source, 32), offset)
            let end := add(dst, mul(mload(values), 32))
            for {} lt(dst, end) {
                dst := add(dst, 32)
                src := add(src, 4)
            } {
                let word := mload(src)
                let x :=
                    or(or(byte(0, word), shl(8, byte(1, word))), or(shl(16, byte(2, word)), shl(24, byte(3, word))))
                let acc := mload(dst)
                let c0 := mod(add(and(acc, mask), mul(w0, x)), p)
                let c1 := mod(add(and(shr(32, acc), mask), mul(w1, x)), p)
                let c2 := mod(add(and(shr(64, acc), mask), mul(w2, x)), p)
                let c3 := mod(add(and(shr(96, acc), mask), mul(w3, x)), p)
                let c4 := mod(add(shr(128, acc), mul(w4, x)), p)
                mstore(dst, or(or(or(c0, shl(32, c1)), or(shl(64, c2), shl(96, c3))), shl(128, c4)))
            }
        }
    }

    /// Byte-reverse a word. The first 20 bytes of `w` are five LE32 limbs
    /// c0..c4; reversed, they are the low 160 bits with c0 in the low lane.
    function reverse(uint256 w) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := or(
                shl(8, and(w, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)),
                and(shr(8, w), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
            )
            v := or(
                shl(16, and(v, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)),
                and(shr(16, v), 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
            )
            v := or(
                shl(32, and(v, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)),
                and(shr(32, v), 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
            )
            v := or(
                shl(64, and(v, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)),
                and(shr(64, v), 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)
            )
            v := or(shl(128, v), shr(128, v))
        }
    }

    function packedExtensions(bytes memory source, uint256 offset, uint256 count)
        internal
        pure
        returns (uint256[] memory values)
    {
        require(offset + 20 * count <= source.length, "packed extension bounds");
        values = new uint256[](count);
        for (uint256 i; i < count; ++i) {
            uint256 w;
            assembly ("memory-safe") { w := mload(add(add(add(source, 32), offset), mul(i, 20))) }
            values[i] = reverse(w) & ((1 << 160) - 1);
        }
    }

    function basePow(uint256 x, uint256 exponent) internal pure returns (uint256 out) {
        require(x < P, "base exponent");
        assembly ("memory-safe") {
            out := 1
            for {} exponent { exponent := shr(1, exponent) } {
                if and(exponent, 1) { out := mulmod(out, x, 0x7f000001) }
                x := mulmod(x, x, 0x7f000001)
            }
        }
    }

    function powers(uint256 x, uint256 n) internal pure returns (uint256[] memory r) {
        r = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            r[i] = x;
            x = mul(x, x);
        }
    }

    function slice(uint256[] memory a, uint256 start, uint256 n) internal pure returns (uint256[] memory b) {
        require(start + n <= a.length, "slice");
        b = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            b[i] = a[start + i];
        }
    }
}
