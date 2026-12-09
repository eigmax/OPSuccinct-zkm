// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
import {StackedWhir as W} from "../src/StackedWhir.sol";
import {KoalaBear as F} from "../src/KoalaBear.sol";
import {KeccakTranscript as T} from "../src/KeccakTranscript.sol";

/// Deliberately a component harness. Incoming transcript/claims are supplied by
/// the test; this contract MUST NOT authorize a Ziren statement or settlement.
contract WhirComponentHarness {
    struct Fixture {
        W.Config config;
        W.Proof proof;
        bytes32[] roots;
        uint256[] stripes;
        uint256[] point;
        bytes32 digest;
        bytes buffered;
        uint256 wordsLeft;
    }

    struct Reader {
        bytes data;
        uint256 at;
    }

    function number(Reader memory r, uint256 n) private pure returns (uint256 x) {
        require(n <= 32 && r.at + n <= r.data.length, "truncated component");
        bytes memory data = r.data;
        uint256 at = r.at;
        assembly ("memory-safe") { x := shr(mul(sub(32, n), 8), mload(add(add(data, 32), at))) }
        r.at += n;
    }

    function vector(Reader memory r, uint256 width, uint256 countBytes) private pure returns (uint256[] memory a) {
        uint256 n = number(r, countBytes);
        require(n <= 65536, "component allocation");
        a = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            a[i] = number(r, width);
        }
    }

    function hashes(Reader memory r, uint256 countBytes) private pure returns (bytes32[] memory a) {
        uint256 n = number(r, countBytes);
        require(n <= 65536, "hash allocation");
        a = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            a[i] = bytes32(number(r, 32));
        }
    }

    function polys(Reader memory r) private pure returns (uint256[][] memory a) {
        uint256 n = number(r, 1);
        a = new uint256[][](n);
        for (uint256 i; i < n; ++i) {
            a[i] = vector(r, 20, 1);
        }
    }

    function decode(bytes memory encoded) private pure returns (Fixture memory a) {
        Reader memory r = Reader(encoded, 0);
        require(number(r, 4) == 0x5a4b5750, "component magic");
        a.config.n = number(r, 1);
        a.config.startingRate = number(r, 1);
        a.config.batchPow = number(r, 1);
        a.config.finalQueries = number(r, 2);
        a.config.finalPow = number(r, 1);
        uint256 n = number(r, 1);
        a.config.rounds = new W.Round[](n);
        for (uint256 i; i < n; ++i) {
            W.Round memory v;
            v.fold = number(r, 1);
            v.rate = number(r, 1);
            v.queries = number(r, 2);
            v.ood = number(r, 1);
            v.queryPow = number(r, 1);
            v.foldPow = vector(r, 1, 1);
            a.config.rounds[i] = v;
        }
        a.digest = bytes32(number(r, 32));
        n = number(r, 1);
        a.buffered = new bytes(n);
        for (uint256 i; i < n; ++i) {
            a.buffered[i] = bytes1(uint8(number(r, 1)));
        }
        a.wordsLeft = number(r, 1);
        a.roots = hashes(r, 1);
        a.stripes = vector(r, 2, 1);
        a.point = vector(r, 20, 1);
        n = number(r, 1);
        a.proof.batch = new uint256[][](n);
        for (uint256 i; i < n; ++i) {
            a.proof.batch[i] = vector(r, 20, 2);
        }
        a.proof.batchPow = number(r, 4);
        n = number(r, 1);
        a.proof.roundPolys = new uint256[][][](n);
        for (uint256 i; i < n; ++i) {
            a.proof.roundPolys[i] = polys(r);
        }
        n = number(r, 1);
        a.proof.roundOod = new uint256[][](n);
        for (uint256 i; i < n; ++i) {
            a.proof.roundOod[i] = vector(r, 20, 1);
        }
        a.proof.roots = hashes(r, 1);
        n = number(r, 1);
        a.proof.openings = new W.Leaf[][](n);
        for (uint256 i; i < n; ++i) {
            uint256 k = number(r, 2);
            a.proof.openings[i] = new W.Leaf[](k);
            for (uint256 j; j < k; ++j) {
                W.Leaf memory leaf;
                uint256 rows = number(r, 2);
                leaf.values = new uint256[][](rows);
                for (uint256 row; row < rows; ++row) {
                    leaf.values[row] = vector(r, 4, 2);
                }
                leaf.path = hashes(r, 1);
                a.proof.openings[i][j] = leaf;
            }
        }
        a.proof.finalPoly = vector(r, 20, 2);
        a.proof.finalPolys = polys(r);
        a.proof.foldPow = vector(r, 4, 1);
        a.proof.finalPow = number(r, 4);
        require(r.at == encoded.length, "component EOF");
    }

    function check(bytes memory encoded, uint256 mutation) public pure returns (bool) {
        Fixture memory a = decode(encoded);
        if (mutation == 4 || mutation == 5) {
            for (uint256 r; r < a.proof.openings.length; ++r) {
                for (uint256 j; j < a.proof.openings[r].length; ++j) {
                    W.Leaf memory leaf = a.proof.openings[r][j];
                    leaf.rows = leaf.values.length;
                    leaf.width = leaf.values[0].length;
                    leaf.source = new bytes(leaf.rows * leaf.width * 4);
                    for (uint256 row; row < leaf.rows; ++row) {
                        for (uint256 col; col < leaf.width; ++col) {
                            uint256 value = leaf.values[row][col];
                            for (uint256 k; k < 4; ++k) {
                                leaf.source[4 * (row * leaf.width + col) + k] = bytes1(uint8(value >> (8 * k)));
                            }
                        }
                    }
                    leaf.values = new uint256[][](0);
                }
            }
            if (mutation == 5) a.proof.openings[0][0].width += 1;
        } else if (mutation != 0) {
            mutate(a, mutation);
        }
        T.State memory t = T.resume(a.digest, a.buffered, a.wordsLeft);
        W.verify(a.proof, a.config, a.roots, a.stripes, a.point, t);
        return true;
    }

    /// Every mutation here must be rejected by W.verify: prover messages,
    /// Merkle paths, grinding witnesses, incoming claims, sum-preserving
    /// sumcheck tampering, swapped openings and noncanonical leaf values.
    /// Changing only the resumed transcript's wordsLeft is deliberately not
    /// listed: the first absorb resets it, exactly as the Rust challenger does.
    function mutate(Fixture memory a, uint256 mutation) private pure {
        if (mutation <= 13 && mutation != 3) mutateMessages(a.proof, mutation);
        else if (mutation <= 21) mutateClaims(a, mutation);
        else mutateShapes(a, mutation);
    }

    function mutateMessages(W.Proof memory p, uint256 mutation) private pure {
        if (mutation == 1) p.roundPolys[0][0][0] = F.add(p.roundPolys[0][0][0], 1);
        if (mutation == 2) p.openings[0][0].values[0][0] = (p.openings[0][0].values[0][0] + 1) % F.P;
        if (mutation == 6) p.finalPoly[0] = F.add(p.finalPoly[0], 1);
        if (mutation == 7) p.openings[0][0].path[0] = bytes32(uint256(p.openings[0][0].path[0]) ^ 1);
        if (mutation == 8) p.roundOod[0][0] = F.add(p.roundOod[0][0], 1);
        if (mutation == 9) p.foldPow[0] = (p.foldPow[0] + 1) % F.P;
        if (mutation == 10) p.roots[0] = bytes32(uint256(p.roots[0]) ^ 1);
        if (mutation == 11) p.finalPow = (p.finalPow + 1) % F.P;
        if (mutation == 12) p.finalPolys[0][0] = F.add(p.finalPolys[0][0], 1);
        if (mutation == 13) p.batch[0][0] = F.add(p.batch[0][0], 1);
    }

    function mutateClaims(Fixture memory a, uint256 mutation) private pure {
        if (mutation == 3) a.digest = bytes32(uint256(a.digest) ^ 1);
        if (mutation == 14) {
            W.Leaf memory last = a.proof.openings[a.proof.openings.length - 1][0];
            last.values[0][0] = (last.values[0][0] + 1) % F.P;
        }
        if (mutation == 15) swapLeaves(a.proof.openings[0]);
        if (mutation == 16) a.point[0] = F.add(a.point[0], 1);
        if (mutation == 17) a.proof.openings[0][0].values[0][0] = F.P;
        if (mutation == 18) {
            // Keeps p(0) + p(1) unchanged, so only the running claim can catch it.
            uint256[] memory q = a.proof.roundPolys[0][0];
            q[0] = F.add(q[0], 1);
            q[1] = F.sub(q[1], 2);
        }
        if (mutation == 19) a.proof.batchPow = (a.proof.batchPow + 1) % F.P;
        if (mutation == 20) {
            uint256 swapped = a.proof.roundOod[0][0];
            a.proof.roundOod[0][0] = a.proof.roundOod[0][1];
            a.proof.roundOod[0][1] = swapped;
        }
        if (mutation == 21) a.stripes[0] += 1;
    }

    function mutateShapes(Fixture memory a, uint256 mutation) private pure {
        if (mutation == 22) {
            bytes32[] memory path = a.proof.openings[1][0].path;
            path[path.length - 1] = bytes32(uint256(path[path.length - 1]) ^ 1);
        }
        if (mutation == 23) {
            uint256 last = a.proof.finalPoly.length - 1;
            a.proof.finalPoly[last] = F.add(a.proof.finalPoly[last], 1);
        }
        if (mutation == 24) a.proof.openings[0][1].values[0][0] = (a.proof.openings[0][1].values[0][0] + 1) % F.P;
        if (mutation == 25) a.roots[0] = bytes32(uint256(a.roots[0]) ^ 1);
        if (mutation == 26) {
            uint256[] memory q = a.proof.finalPolys[a.proof.finalPolys.length - 1];
            q[0] = F.add(q[0], 1);
            q[2] = F.sub(q[2], 2);
        }
        if (mutation == 27) swapLeaves(a.proof.openings[1]);
        if (mutation == 28) a.proof.openings[0][0].values[0][0] |= 1 << 128;
        if (mutation == 29) {
            uint256 last = a.proof.foldPow.length - 1;
            a.proof.foldPow[last] = (a.proof.foldPow[last] + 1) % F.P;
        }
        if (mutation > 29) revert("unknown mutation");
    }

    function swapLeaves(W.Leaf[] memory round) private pure {
        W.Leaf memory swapped = round[0];
        round[0] = round[1];
        round[1] = swapped;
    }
}

interface WhirVm {
    function envString(string calldata) external returns (string memory);
    function readFileBinary(string calldata) external view returns (bytes memory);
}

contract StackedWhirTest {
    WhirVm constant vm = WhirVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    event ComponentGas(uint256 executionGas, uint256 abiBytes);

    function testSavedFullShrinkWhirComponent() public {
        bytes memory encoded = vm.readFileBinary(string.concat(vm.envString("WIRE_FIXTURE"), "/whir.component.bin"));
        WhirComponentHarness h = new WhirComponentHarness();
        uint256 before = gasleft();
        require(h.check(encoded, 0));
        emit ComponentGas(before - gasleft(), encoded.length);
        for (uint256 i = 1; i <= 29; ++i) {
            if (i == 4 || i == 5) continue;
            (bool ok, bytes memory error) = address(h).staticcall(abi.encodeCall(h.check, (encoded, i)));
            require(!ok && error.length > 0, "altered component accepted or OOG");
        }
    }

    function testSavedPackedWhirComponentParity() public {
        bytes memory encoded = vm.readFileBinary(string.concat(vm.envString("WIRE_FIXTURE"), "/whir.component.bin"));
        WhirComponentHarness h = new WhirComponentHarness();
        require(h.check(encoded, 4), "packed WHIR replay");
        (bool ok, bytes memory error) = address(h).staticcall(abi.encodeCall(h.check, (encoded, uint256(5))));
        require(!ok && error.length > 0, "packed leaf shape accepted or OOG");
    }

    function testExtensionBasisAndInversion() public pure {
        // X^5 = 1 - X^2 in the native basis.
        uint256 x = uint256(1) << 32;
        uint256 x2 = F.mul(x, x);
        require(x2 == uint256(1) << 64 && F.mul(F.mul(x2, x2), x) == F.sub(1, x2));
        uint256 a = uint256(13) | (uint256(2) << 32) | (uint256(11) << 64) | (uint256(7) << 96) | (uint256(5) << 128);
        require(F.mul(a, F.inv(a)) == 1 && F.inv(F.inv(a)) == a);
        require(F.inv(3) == F.basePow(3, F.P - 2) && F.frobenius(F.P - 2) == F.P - 2);
        require(F.frobenius(F.frobenius(F.frobenius(F.frobenius(F.frobenius(a))))) == a);
        require(
            F.sub(F.add(a, x), x) == a && F.canonical(a) && !F.canonical(a | (F.P << 128))
                && !F.canonical(a | (1 << 160))
        );
        uint256[] memory v = new uint256[](4);
        for (uint256 i; i < 4; ++i) {
            v[i] = i + 1;
        }
        uint256[] memory p = new uint256[](2);
        p[0] = 5;
        p[1] = 7;
        require(F.mle(v, p) == 20);
        require(F.mono(v, p) == 172);
    }
}
