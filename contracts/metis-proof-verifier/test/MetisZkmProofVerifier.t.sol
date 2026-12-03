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
    bytes32 constant RANGE_A = keccak256("range vkey commitment A");
    bytes32 constant RANGE_B = keccak256("range vkey commitment B");
    bytes32 constant DA_A = keccak256("da vkey commitment A");
    bytes32 constant DA_B = keccak256("da vkey commitment B");
    bytes32 constant ROLLUP = keccak256("rollup config");
    bytes32 constant GENESIS = keccak256("metiszkm_genesis");
    bytes32 constant UPGRADE = keccak256("upgrade");
    address constant OWNER = address(0xA11CE);
    /// Selector 0x01020304 (the mock's VERIFIER_HASH prefix), then the proof.
    bytes constant ZK_PROOF = hex"0102030405";

    MockZkmVerifier mock;
    /// As `L1Settlement.rangeVerifier`.
    MetisZkmProofVerifier verifier;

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

    /// The public values `L1Settlement.acceptRange` passes to its range verifier.
    function values(bytes32 rangeVkeyCommitment) internal pure returns (SettlementPublicValues memory) {
        return SettlementPublicValues({
            network: keccak256("network"),
            instance: keccak256("instance"),
            profile: keccak256("profile"),
            batch: keccak256("batch"),
            replay: keccak256("replay"),
            openings: keccak256("openings"),
            historyCheckpointID: keccak256("checkpoint"),
            rollupConfigHash: ROLLUP,
            rangeVkeyCommitment: rangeVkeyCommitment,
            daVkeyCommitment: DA_A,
            parent: anchor(100),
            post: anchor(130)
        });
    }

    /// The digest of the bytes the guest commits, `abi.encode` of the values.
    function digest(SettlementPublicValues memory v) internal pure returns (bytes32) {
        return sha256(abi.encode(v));
    }

    function config(
        bytes32 aggregationVkey,
        bytes32 rangeVkeyCommitment,
        bytes32 daVkeyCommitment,
        bytes32 rollupConfigHash
    ) internal pure returns (MetisZkmProofVerifier.MetisZkmConfig memory) {
        return MetisZkmProofVerifier.MetisZkmConfig({
            aggregationVkey: aggregationVkey,
            rangeVkeyCommitment: rangeVkeyCommitment,
            daVkeyCommitment: daVkeyCommitment,
            rollupConfigHash: rollupConfigHash
        });
    }

    function setUp() public {
        mock = new MockZkmVerifier();
        verifier = new MetisZkmProofVerifier(OWNER, address(mock), config(AGG_VKEY, RANGE_A, DA_A, ROLLUP));
        mock.expect(AGG_VKEY, ZK_PROOF, digest(values(RANGE_A)));
    }

    function testInterfaceSignature() public pure {
        bytes32 signature = keccak256(
            "verify(bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,"
            "(uint64,bytes32,bytes32,uint64,bytes32,bytes32,(bool,bytes32,bytes32,uint64)),"
            "(uint64,bytes32,bytes32,uint64,bytes32,bytes32,(bool,bytes32,bytes32,uint64))),bytes)"
        );
        require(IProofVerifier.verify.selector == bytes4(signature), "selector");
    }

    function testGenesisConfig() public view {
        require(verifier.GENESIS_CONFIG_NAME() == GENESIS, "genesis name");
        (bytes32 aggregationVkey, bytes32 rangeVkeyCommitment, bytes32 daVkeyCommitment, bytes32 rollupConfigHash) =
            verifier.metisZkmConfigs(GENESIS);
        require(
            aggregationVkey == AGG_VKEY && rangeVkeyCommitment == RANGE_A && daVkeyCommitment == DA_A
                && rollupConfigHash == ROLLUP,
            "genesis"
        );
        require(verifier.verify(GENESIS, values(RANGE_A), ZK_PROOF), "valid proof rejected");
    }

    function testRejectsUnknownConfigOrMismatchedValues() public {
        require(!verifier.verify(UPGRADE, values(RANGE_A), ZK_PROOF), "unknown config accepted");

        // A valid proof whose guest used range key B, while the config names A.
        mock.expect(AGG_VKEY, ZK_PROOF, digest(values(RANGE_B)));
        require(!verifier.verify(GENESIS, values(RANGE_B), ZK_PROOF), "other range key accepted");

        // A valid proof whose guest used DA key B, while the config names A.
        SettlementPublicValues memory otherDa = values(RANGE_A);
        otherDa.daVkeyCommitment = DA_B;
        mock.expect(AGG_VKEY, ZK_PROOF, digest(otherDa));
        require(!verifier.verify(GENESIS, otherDa, ZK_PROOF), "other DA key accepted");

        // A valid proof for another rollup config.
        SettlementPublicValues memory otherChain = values(RANGE_A);
        otherChain.rollupConfigHash = keccak256("other rollup config");
        mock.expect(AGG_VKEY, ZK_PROOF, digest(otherChain));
        require(!verifier.verify(GENESIS, otherChain, ZK_PROOF), "other rollup config accepted");
    }

    function testOwnerAddsAndDeletesConfigs() public {
        bytes32 newVkey = keccak256("aggregation vkey 2");
        vm.prank(OWNER);
        verifier.addMetisZkmConfig(UPGRADE, ROLLUP, newVkey, RANGE_B, DA_A);
        mock.expect(newVkey, ZK_PROOF, digest(values(RANGE_B)));
        require(verifier.verify(UPGRADE, values(RANGE_B), ZK_PROOF), "added config rejected");
        // The genesis config still uses the old aggregation key.
        require(!verifier.verify(GENESIS, values(RANGE_B), ZK_PROOF), "proof crossed configs");

        vm.prank(OWNER);
        verifier.deleteMetisZkmConfig(UPGRADE);
        require(!verifier.verify(UPGRADE, values(RANGE_B), ZK_PROOF), "deleted config accepted");

        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.ConfigAlreadyExists.selector));
        verifier.addMetisZkmConfig(GENESIS, ROLLUP, newVkey, RANGE_B, DA_A);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.EmptyConfigName.selector));
        verifier.addMetisZkmConfig(bytes32(0), ROLLUP, newVkey, RANGE_B, DA_A);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        verifier.addMetisZkmConfig(UPGRADE, ROLLUP, newVkey, bytes32(0), DA_A);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        verifier.addMetisZkmConfig(UPGRADE, ROLLUP, newVkey, RANGE_B, bytes32(0));
    }

    function testReturnsFalseOnRejection() public {
        SettlementPublicValues memory tampered = values(RANGE_A);
        tampered.post.executionStateRoot = keccak256("other root");
        require(!verifier.verify(GENESIS, tampered, ZK_PROOF), "tampered public values accepted");
        require(!verifier.verify(GENESIS, values(RANGE_A), hex"01020304ff"), "tampered proof accepted");
        require(!verifier.verify(GENESIS, values(RANGE_A), hex""), "empty proof accepted");
    }

    function testVerifiesThroughGateway() public {
        ZKMVerifierGateway gateway = new ZKMVerifierGateway(address(this));
        vm.prank(OWNER);
        verifier.updateVerifier(address(gateway));
        require(!verifier.verify(GENESIS, values(RANGE_A), ZK_PROOF), "unrouted proof accepted");

        gateway.addRoute(address(mock));
        require(verifier.verify(GENESIS, values(RANGE_A), ZK_PROOF), "routed proof rejected");

        gateway.freezeRoute(bytes4(0x01020304));
        require(!verifier.verify(GENESIS, values(RANGE_A), ZK_PROOF), "frozen route accepted");
    }

    function testOnlyOwnerAdministersAndZeroOwnerFreezes() public {
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.updateVerifier(address(mock));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.addMetisZkmConfig(UPGRADE, ROLLUP, AGG_VKEY, RANGE_B, DA_A);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.deleteMetisZkmConfig(GENESIS);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.transferOwnership(address(this));

        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidVerifier.selector));
        verifier.updateVerifier(address(0x1234));

        vm.prank(OWNER);
        verifier.transferOwnership(address(0));
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.NotOwner.selector));
        verifier.deleteMetisZkmConfig(GENESIS);
        require(verifier.verify(GENESIS, values(RANGE_A), ZK_PROOF), "frozen configuration changed");
    }

    function testConstructorRejectsInvalidConfiguration() public {
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidVerifier.selector));
        new MetisZkmProofVerifier(OWNER, address(0x1234), config(AGG_VKEY, RANGE_A, DA_A, ROLLUP));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        new MetisZkmProofVerifier(OWNER, address(mock), config(bytes32(0), RANGE_A, DA_A, ROLLUP));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        new MetisZkmProofVerifier(OWNER, address(mock), config(AGG_VKEY, bytes32(0), DA_A, ROLLUP));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        new MetisZkmProofVerifier(OWNER, address(mock), config(AGG_VKEY, RANGE_A, DA_A, bytes32(0)));
        vm.expectRevert(abi.encodeWithSelector(MetisZkmProofVerifier.InvalidMetisZkmConfig.selector));
        new MetisZkmProofVerifier(OWNER, address(mock), config(AGG_VKEY, RANGE_A, bytes32(0), ROLLUP));
    }
}
