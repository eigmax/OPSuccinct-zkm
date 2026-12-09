// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
import {VerifierArithmetic as A} from "../src/VerifierArithmetic.sol";
import {KoalaBear as F} from "../src/KoalaBear.sol";

contract ArithmeticHarness {
    function run(bytes memory program, bytes memory packet, uint256[] memory regs)
        external
        pure
        returns (uint256 next, uint256[] memory result)
    {
        return (A.run(program, packet, regs, 0, 5, 1), regs);
    }
}

contract VerifierArithmeticTest {
    function normal(uint160 x) private pure returns (uint256 out) {
        for (uint256 i; i < 5; ++i) {
            out |= (uint256(uint32(x >> (32 * i))) % F.P) << (32 * i);
        }
    }

    function packet(uint256 a, bytes32 hash) private pure returns (bytes memory out) {
        out = new bytes(38);
        for (uint256 i; i < 20; ++i) {
            out = bytes.concat(out, bytes1(uint8(a >> (8 * i))));
        }
        out = bytes.concat(out, hash);
    }

    function binary(uint8 op, uint32 dst, uint32 a, uint32 b) private pure returns (bytes memory) {
        return abi.encodePacked(op, dst, a, b);
    }

    function testFuzzArithmeticAndRegisterReuse(uint160 aa, uint160 bb, uint32 scalar) public pure {
        uint256 a = normal(aa);
        uint256 b = normal(bb);
        uint32 s = uint32(uint256(scalar) % F.P);
        bytes32 hash = keccak256(abi.encode(a, b));
        uint256[] memory regs = new uint256[](5);
        regs[0] = a;
        regs[1] = b;
        regs[4] = uint256(hash);
        bytes memory program = bytes.concat(
            binary(4, 0, 0, 1),
            binary(5, 2, 0, 0x20000000),
            binary(6, 3, 2, 0x20000000),
            binary(23, 3, 3, 0x80000000 | s),
            binary(20, 0, 0x80000000 | s, 0x40000000),
            binary(21, 0, 0, 0x80000000 | s),
            binary(22, 0, 0, 0x80000000 | s),
            abi.encodePacked(uint8(8), uint32(2), uint32(1)),
            abi.encodePacked(uint8(8), uint32(0x10000000), uint32(4)),
            hex"ff"
        );
        require(A.run(program, packet(a, hash), regs, 0, 5, 1) == program.length - 1, "arithmetic PC");
        require(regs[0] == mulmod(uint32(a), s, F.P) && regs[1] == b && regs[2] == b, "scalar/register mismatch");
        require(regs[3] == F.mul(F.mul(a, b), s), "extension arithmetic mismatch");
    }

    /// The quintic field itself: the reduction X^5 = 1 - X^2, the field laws
    /// and fixed products/inverses computed by the independent Python model.
    function testFuzzExtensionFieldLaws(uint160 aa, uint160 bb, uint160 cc) public pure {
        uint256 a = normal(aa);
        uint256 b = normal(bb);
        uint256 c = normal(cc);
        uint256 x = 1 << 32;
        require(F.mul(F.mul(F.mul(x, x), F.mul(x, x)), x) == F.sub(1, F.mul(x, x)), "basis");
        require(F.canonical(F.mul(a, b)) && F.mul(a, b) == F.mul(b, a), "commutative");
        require(F.mul(F.mul(a, b), c) == F.mul(a, F.mul(b, c)), "associative");
        require(F.mul(a, F.add(b, c)) == F.add(F.mul(a, b), F.mul(a, c)), "distributive");
        require(F.mul(a, F.sub(b, c)) == F.sub(F.mul(a, b), F.mul(a, c)), "distributive over sub");
        if (a != 0) require(F.mul(a, F.inv(a)) == 1 && F.canonical(F.inv(a)), "inverse");
        uint256 u = 0x006fedcba9000000010badcafe7f00000012345678;
        uint256 v = 0x003c3c3c3c7f00000051234567000000027effffff;
        require(F.mul(u, v) == 0x0042c301875889c96e7bfec91152dfe50270af212d, "model product");
        require(F.inv(u) == 0x0045ec74bc54f287555de7987115c6cee33496224c, "model inverse");
    }

    function testRejectInvalidArithmeticOperands() public {
        ArithmeticHarness h = new ArithmeticHarness();
        uint256[] memory regs = new uint256[](5);
        bytes memory data = packet(0, bytes32(0));
        bytes[6] memory bad = [
            binary(4, 0, 0x20000001, 0),
            binary(4, 0, 0x40000005, 0),
            binary(4, 0, 0x10000001, 0),
            binary(4, 0, 5, 0),
            binary(4, 5, 0, 0),
            hex"040000000000000000"
        ];
        for (uint256 i; i < bad.length; ++i) {
            (bool ok, bytes memory error) = address(h).staticcall(abi.encodeCall(h.run, (bad[i], data, regs)));
            require(!ok && error.length == 4, "bad operand accepted or OOG");
        }
        bytes memory wrong = abi.encodePacked(uint8(8), uint32(0x80000000), uint32(0x80000001));
        (bool equalityOk, bytes memory equalityError) =
            address(h).staticcall(abi.encodeCall(h.run, (wrong, data, regs)));
        require(!equalityOk && equalityError.length == 100, "bad equality accepted or OOG");
    }
}
