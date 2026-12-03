// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {MetisZkmProofVerifier} from "../src/MetisZkmProofVerifier.sol";
import {IProofVerifier} from "../src/IProofVerifier.sol";
import {OutboxCheckpoint, SettlementPublicValues, StateAnchor} from "../src/SettlementTypes.sol";
import {IZKMVerifierWithHash} from "@zkm-contracts/IZKMVerifier.sol";
import {ZKMVerifierGateway} from "@zkm-contracts/ZKMVerifierGateway.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes calldata) external;
}

/// Accepts exactly one (program key, public values digest, proof) triple and
/// reverts otherwise, as a Ziren verifier accepts exactly the proofs of a program.
contract MockZkmVerifier is IZKMVerifierWithHash {
    error Rejected();

    bytes32 public expectedVkey;
    bytes32 public expectedDigest;
    bytes32 public expectedProofHash;

    function VERIFIER_HASH() external pure returns (bytes32) {
        return 0x0102030400000000000000000000000000000000000000000000000000000000;
    }

    function expect(bytes32 vkey, bytes calldata proof, bytes32 digest) external {
        expectedVkey = vkey;
        expectedProofHash = keccak256(proof);
        expectedDigest = digest;
    }

    function verifyProof(bytes32 vkey, bytes calldata publicValues, bytes calldata proof) external view {
        if (vkey != expectedVkey || sha256(publicValues) != expectedDigest || keccak256(proof) != expectedProofHash) {
            revert Rejected();
        }
    }
}

contract MetisZkmProofVerifierTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant AGG_VKEY = keccak256("aggregation vkey");
    address constant OWNER = address(0xA11CE);
    /// Selector 0x01020304 (the mock's VERIFIER_HASH prefix), then the proof.
    bytes constant PROOF = hex"0102030405";

    MockZkmVerifier mock;
    MetisZkmProofVerifier verifier;
    bytes publicValues;

    function anchor(uint64 h) internal pure returns (StateAnchor memory) {
        return StateAnchor({
            consensusHeight: h,
            consensusBlockID: keccak256(abi.encode("block", h)),
            consensusStateRoot: keccak256(abi.encode("cl root", h)),
            executionHeight: h,
            executionBlockHash: keccak256(abi.encode("el hash", h)),
            executionStateRoot: keccak256(abi.encode("el root", h)),
            outbox: OutboxCheckpoint(true, keccak256("outbox"), keccak256(abi.encode("outbox root", h)), h)
        });
    }

    /// The bytes `L1Settlement.acceptRange` passes to its range verifier.
    function settlementValues() internal pure returns (bytes memory) {
        return abi.encode(
            SettlementPublicValues({
                network: keccak256("network"),
                instance: keccak256("instance"),
                profile: keccak256("profile"),
                batch: keccak256("batch"),
                replay: keccak256("replay"),
                openings: keccak256("openings"),
                historyCheckpointID: keccak256("checkpoint"),
                parent: anchor(100),
                post: anchor(130)
            })
        );
    }

    function setUp() public {
        mock = new MockZkmVerifier();
        verifier = new MetisZkmProofVerifier(OWNER, address(mock), AGG_VKEY);
        publicValues = settlementValues();
        mock.expect(AGG_VKEY, PROOF, sha256(publicValues));
    }

    function testMatchesMetisInterface() public pure {
        require(IProofVerifier.verify.selector == bytes4(keccak256("verify(bytes,bytes)")), "selector");
    }

    function testAcceptsProofOfConfiguredProgram() public view {
        require(verifier.verify(publicValues, PROOF), "valid proof rejected");
    }

    function testReturnsFalseOnRejection() public {
        bytes memory tampered = publicValues;
        tampered[tampered.length - 1] ^= 0x01;
        require(!verifier.verify(tampered, PROOF), "tampered public values accepted");
        require(!verifier.verify(publicValues, hex"01020304ff"), "tampered proof accepted");
        require(!verifier.verify(publicValues, hex""), "empty proof accepted");

        vm.prank(OWNER);
        verifier.updateProgramVKey(keccak256("other program"));
        require(!verifier.verify(publicValues, PROOF), "proof of another program accepted");
    }

    function testVerifiesThroughGateway() public {
        ZKMVerifierGateway gateway = new ZKMVerifierGateway(address(this));
        vm.prank(OWNER);
        verifier.updateVerifier(address(gateway));
        require(!verifier.verify(publicValues, PROOF), "unrouted proof accepted");

        gateway.addRoute(address(mock));
        require(verifier.verify(publicValues, PROOF), "routed proof rejected");

        gateway.freezeRoute(bytes4(0x01020304));
        require(!verifier.verify(publicValues, PROOF), "frozen route accepted");
    }

    function testOnlyOwnerAdministersAndZeroOwnerFreezes() public {
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.updateVerifier(address(mock));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.updateProgramVKey(AGG_VKEY);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.transferOwnership(address(this));

        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidVerifier.selector));
        verifier.updateVerifier(address(0x1234));
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidProgramVKey.selector));
        verifier.updateProgramVKey(bytes32(0));

        vm.prank(OWNER);
        verifier.transferOwnership(address(0));
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.updateProgramVKey(keccak256("other program"));
        require(verifier.verify(publicValues, PROOF), "frozen configuration changed");
    }

    function testConstructorRejectsInvalidConfiguration() public {
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidVerifier.selector));
        new MetisZkmProofVerifier(OWNER, address(0x1234), AGG_VKEY);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidProgramVKey.selector));
        new MetisZkmProofVerifier(OWNER, address(mock), bytes32(0));
    }
}
