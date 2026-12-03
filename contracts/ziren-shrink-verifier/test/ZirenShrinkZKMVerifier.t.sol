// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ZirenShrinkZKMVerifier, IZirenShrinkTerminal} from "../src/ZirenShrinkZKMVerifier.sol";
import {ZKMVerifierGateway} from "@zkm-contracts/ZKMVerifierGateway.sol";

interface Vm {
    function expectRevert(bytes calldata) external;
}

/// Accepts exactly one (wire, digest) pair, like an approved terminal accepts
/// exactly the proofs of its pinned guest.
contract MockTerminal is IZirenShrinkTerminal {
    bytes32 public immutable wireHash;
    bytes32 public immutable digest;

    constructor(bytes memory wire, bytes32 digest_) {
        wireHash = keccak256(wire);
        digest = digest_;
    }

    function verify(bytes calldata wire, bytes32 outputDigest) external view returns (bool) {
        return keccak256(wire) == wireHash && outputDigest == digest;
    }
}

contract ZirenShrinkZKMVerifierTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant VKEY = keccak256("aggregation vkey");
    bytes constant WIRE = hex"a1b2c3";
    bytes constant PUBLIC_VALUES = hex"00112233";

    MockTerminal terminal;
    ZirenShrinkZKMVerifier adapter;
    bytes4 selector;

    function setUp() public {
        terminal = new MockTerminal(WIRE, sha256(PUBLIC_VALUES));
        adapter = new ZirenShrinkZKMVerifier(terminal, VKEY);
        selector = bytes4(adapter.VERIFIER_HASH());
    }

    function proof(bytes memory wire) internal view returns (bytes memory) {
        return abi.encodePacked(selector, wire);
    }

    function testSelectorIsStableAndNonZero() public view {
        require(adapter.VERIFIER_HASH() == keccak256("ZIREN_COMPACT_SHRINK_KECCAK256_V1"), "hash");
        require(selector != bytes4(0), "zero selector");
    }

    function testAcceptsValidProof() public view {
        adapter.verifyProof(VKEY, PUBLIC_VALUES, proof(WIRE));
    }

    function testRejectsWrongSelector() public {
        bytes memory p = proof(WIRE);
        p[0] ^= 0x01;
        vm.expectRevert(
            abi.encodeWithSelector(
                ZirenShrinkZKMVerifier.WrongVerifierSelector.selector, selector ^ bytes4(0x01000000), selector
            )
        );
        adapter.verifyProof(VKEY, PUBLIC_VALUES, p);
    }

    function testRejectsShortProof() public {
        vm.expectRevert(abi.encodeWithSelector(ZirenShrinkZKMVerifier.InvalidProof.selector));
        adapter.verifyProof(VKEY, PUBLIC_VALUES, hex"010203");
    }

    function testRejectsOtherProgram() public {
        bytes32 other = keccak256("range vkey");
        vm.expectRevert(abi.encodeWithSelector(ZirenShrinkZKMVerifier.WrongProgramVKey.selector, other, VKEY));
        adapter.verifyProof(other, PUBLIC_VALUES, proof(WIRE));
    }

    function testRejectsTamperedProofOrPublicValues() public {
        vm.expectRevert(abi.encodeWithSelector(ZirenShrinkZKMVerifier.InvalidProof.selector));
        adapter.verifyProof(VKEY, PUBLIC_VALUES, proof(hex"a1b2c4"));
        vm.expectRevert(abi.encodeWithSelector(ZirenShrinkZKMVerifier.InvalidProof.selector));
        adapter.verifyProof(VKEY, hex"00112234", proof(WIRE));
    }

    function testRoutesThroughGateway() public {
        ZKMVerifierGateway gateway = new ZKMVerifierGateway(address(this));
        gateway.addRoute(address(adapter));
        gateway.verifyProof(VKEY, PUBLIC_VALUES, proof(WIRE));
        vm.expectRevert(abi.encodeWithSelector(ZirenShrinkZKMVerifier.InvalidProof.selector));
        gateway.verifyProof(VKEY, hex"00112234", proof(WIRE));
    }
}
