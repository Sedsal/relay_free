// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * RelayFree v0.2
 * - Adds EIP-712 typed-data commitments (keeps EIP-191 for backward-compat)
 * - Parameterized partial slashing + protocol treasury
 * - Builder header announcements (anti-spam via deposit requirement)
 * - Minimal MockVerifier for local testing
 */

interface IVerifier {
    function verifyProposedBlockHeader(
        address proposer,
        uint64 slot,
        bytes32 producedHeader,
        bytes calldata proof
    ) external view returns (bool);

    function verifyHeaderInSet(
        bytes32 commitmentRoot,
        bytes32 header,
        bytes calldata proof,
        bool expectMember
    ) external view returns (bool);

    function verifyBuilderInvalidBlock(
        address builder,
        uint64 slot,
        bytes32 header,
        bytes calldata proof
    ) external view returns (bool);
}

library SafeCast64 {
    function toUint64(uint256 x) internal pure returns (uint64) {
        require(x <= type(uint64).max, "overflow");
        return uint64(x);
    }
}

contract RelayFree {
    using SafeCast64 for uint256;

    // --------------------------- Errors ---------------------------
    error NotDeposited();
    error AlreadyDeposited();
    error BelowMinimum();
    error CooldownPending(uint256 unlockTime);
    error NoCooldown();
    error NothingToWithdraw();
    error InvalidSignature();
    error UnknownCommitment();
    error VerifierRejected();
    error ZeroAddress();
    error NotOwner();

    // --------------------------- Roles & storage ---------------------------
    address public owner;
    IVerifier public verifier;              // Pluggable proof verifier

    uint256 public minProposerDeposit;      // wei
    uint256 public minBuilderDeposit;       // wei
    uint256 public withdrawalDelay;         // seconds

    // Reward splits (basis points: 10000 = 100%)
    uint16 public proposerFraudReporterBps = 10000; // 100% of slashed proposer -> reporter (builder)
    uint16 public builderFraudProposerBps  = 9000;  // 90% of slashed builder -> affected proposer
    uint16 public builderFraudReporterBps  = 1000;  // 10% of slashed builder -> reporter

    // Partial slashing amounts (bps of defendant's current deposit)
    uint16 public proposerSlashBps = 10000; // 100% by default
    uint16 public builderSlashBps  = 10000; // 100% by default

    // Protocol treasury (receives any leftover from distributions)
    address public treasury;
    uint256 public treasuryAccrued; // pull pattern for safety

    // Deposits
    mapping(address => uint256) public proposerDeposit;
    mapping(address => uint256) public builderDeposit;

    // Cooldown windows
    struct Cooldown {
        bool    pending;
        uint64  unlockTime; // unix seconds
    }
    mapping(address => Cooldown) public proposerCooldown;
    mapping(address => Cooldown) public builderCooldown;

    // Pull payments for rewards/slashed funds
    mapping(address => uint256) public rewards; // claim via withdrawRewards()

    // Proposer commitments per slot (optional on-chain posting)
    struct Commitment {
        bytes32 root;      // Merkle/Sparse-Merkle/Set commitment of headers for that slot
        uint64  timestamp; // when posted on-chain (if posted)
    }
    // commitments[proposer][slot] => Commitment
    mapping(address => mapping(uint64 => Commitment)) public commitments;

    // --------------------------- EIP-712 (v4) ---------------------------
    string private constant NAME = "RelayFree";
    string private constant VERSION = "0.2";

    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant COMMITMENT_TYPEHASH = keccak256(
        "Commitment(address proposer,uint64 slot,bytes32 root)"
    );

    bytes32 private immutable _nameHash = keccak256(bytes(NAME));
    bytes32 private immutable _versionHash = keccak256(bytes(VERSION));
    bytes32 private immutable _domainSeparator;

    // EIP-191 fallback tag (kept for compatibility with v0.1 off-chain tooling)
    bytes32 private constant SIGNED_COMMITMENT_PREFIX =
        keccak256("RelayFree:SignedCommitment(v0.1)");

    // To prevent replay across deployments when using EIP-191
    bytes32 public immutable deploymentDomain;

    // --------------------------- Builder Announcements ---------------------------
    struct Announcement {
        bytes32 header;          // header hash
        uint64  slot;            // slot announced for
        uint96  bidWei;          // bid + expected fees (declared)
        bool    hasConditionalTx;// builder claims a conditional tx exists off-chain
        uint64  timestamp;       // when announced on-chain
    }
    // announcements[builder][slot][header] -> Announcement
    mapping(address => mapping(uint64 => mapping(bytes32 => Announcement))) public announcements;

    // --------------------------- Events ---------------------------
    event VerifierUpdated(address indexed verifier);
    event ParamsUpdated(uint256 minProp, uint256 minBuild, uint256 withdrawalDelay);
    event SlashingParamsUpdated(uint16 proposerSlashBps, uint16 builderSlashBps);
    event SplitsUpdated(uint16 proposerFraudReporterBps, uint16 builderFraudProposerBps, uint16 builderFraudReporterBps);
    event TreasuryUpdated(address indexed treasury);

    event Deposited(address indexed user, bool indexed isProposer, uint256 amount, uint256 newBalance);
    event WithdrawRequested(address indexed user, bool indexed isProposer, uint256 unlockTime);
    event WithdrawFinalized(address indexed user, bool indexed isProposer, uint256 amount);
    event RewardsWithdrawn(address indexed user, uint256 amount);
    event TreasuryWithdrawn(uint256 amount, address to);

    event CommitmentPosted(address indexed proposer, uint64 indexed slot, bytes32 root);
    event CommitmentRecordedFromSig(address indexed proposer, uint64 indexed slot, bytes32 root, address indexed submitter, bool eip712);

    event ProposerSlashed(
        address indexed proposer,
        uint64 indexed slot,
        bytes32 producedHeader,
        bytes32 committedRoot,
        address indexed reporter,
        uint256 slashAmount,
        uint256 remainingDeposit
    );
    event BuilderSlashed(
        address indexed builder,
        uint64 indexed slot,
        bytes32 header,
        address indexed affectedProposer,
        address reporter,
        uint256 slashAmount,
        uint256 remainingDeposit
    );

    event HeaderAnnounced(
        address indexed builder,
        uint64 indexed slot,
        bytes32 indexed header,
        uint96 bidWei,
        bool hasConditionalTx
    );

    // --------------------------- Modifiers ---------------------------
    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    // --------------------------- Constructor ---------------------------
    constructor(
        address _verifier,
        address _treasury,
        uint256 _minProposerDeposit,
        uint256 _minBuilderDeposit,
        uint256 _withdrawalDelaySeconds
    ) {
        if (_verifier == address(0)) revert ZeroAddress();
        owner = msg.sender;
        verifier = IVerifier(_verifier);
        minProposerDeposit = _minProposerDeposit;
        minBuilderDeposit  = _minBuilderDeposit;
        withdrawalDelay    = _withdrawalDelaySeconds;
        treasury           = _treasury;

        // EIP-712 domain separator
        _domainSeparator = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                _nameHash,
                _versionHash,
                block.chainid,
                address(this)
            )
        );

        // EIP-191 domain (v0.1 compatibility)
        deploymentDomain = keccak256(abi.encodePacked(address(this), block.chainid, msg.sender));

        emit VerifierUpdated(_verifier);
        emit TreasuryUpdated(_treasury);
        emit ParamsUpdated(_minProposerDeposit, _minBuilderDeposit, _withdrawalDelaySeconds);
    }

    // --------------------------- Admin ---------------------------
    function setVerifier(address _verifier) external onlyOwner {
        if (_verifier == address(0)) revert ZeroAddress();
        verifier = IVerifier(_verifier);
        emit VerifierUpdated(_verifier);
    }

    function setParams(
        uint256 _minProp,
        uint256 _minBuild,
        uint256 _withdrawalDelay
    ) external onlyOwner {
        minProposerDeposit = _minProp;
        minBuilderDeposit  = _minBuild;
        withdrawalDelay    = _withdrawalDelay;
        emit ParamsUpdated(_minProp, _minBuild, _withdrawalDelay);
    }

    function setSplits(
        uint16 _propFraudReporterBps,
        uint16 _buildFraudProposerBps,
        uint16 _buildFraudReporterBps
    ) external onlyOwner {
        require(_propFraudReporterBps <= 10000 && _buildFraudProposerBps <= 10000 && _buildFraudReporterBps <= 10000, "bad bps");
        proposerFraudReporterBps = _propFraudReporterBps;
        builderFraudProposerBps  = _buildFraudProposerBps;
        builderFraudReporterBps  = _buildFraudReporterBps;
        emit SplitsUpdated(_propFraudReporterBps, _buildFraudProposerBps, _buildFraudReporterBps);
    }

    function setSlashingBps(uint16 _proposerSlashBps, uint16 _builderSlashBps) external onlyOwner {
        require(_proposerSlashBps <= 10000 && _builderSlashBps <= 10000, "bad bps");
        proposerSlashBps = _proposerSlashBps;
        builderSlashBps  = _builderSlashBps;
        emit SlashingParamsUpdated(_proposerSlashBps, _builderSlashBps);
    }

    function setTreasury(address _treasury) external onlyOwner {
        treasury = _treasury; // can be zero to accumulate in contract until set
        emit TreasuryUpdated(_treasury);
    }

    function withdrawTreasury(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "bad to");
        require(amount <= treasuryAccrued, "exceeds accrued");
        treasuryAccrued -= amount;
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "transfer failed");
        emit TreasuryWithdrawn(amount, to);
    }

    // --------------------------- Deposits ---------------------------
    function depositProposer() external payable {
        if (proposerDeposit[msg.sender] > 0) revert AlreadyDeposited();
        if (msg.value < minProposerDeposit) revert BelowMinimum();
        proposerDeposit[msg.sender] = msg.value;
        emit Deposited(msg.sender, true, msg.value, msg.value);
    }

    function depositBuilder() external payable {
        if (builderDeposit[msg.sender] > 0) revert AlreadyDeposited();
        if (msg.value < minBuilderDeposit) revert BelowMinimum();
        builderDeposit[msg.sender] = msg.value;
        emit Deposited(msg.sender, false, msg.value, msg.value);
    }

    // Optional top-ups
    function topUpProposer() external payable {
        if (proposerDeposit[msg.sender] == 0) revert NotDeposited();
        proposerDeposit[msg.sender] += msg.value;
        emit Deposited(msg.sender, true, msg.value, proposerDeposit[msg.sender]);
    }

    function topUpBuilder() external payable {
        if (builderDeposit[msg.sender] == 0) revert NotDeposited();
        builderDeposit[msg.sender] += msg.value;
        emit Deposited(msg.sender, false, msg.value, builderDeposit[msg.sender]);
    }

    // --------------------------- Withdrawals ---------------------------
    function requestWithdrawProposer() external {
        if (proposerDeposit[msg.sender] == 0) revert NotDeposited();
        Cooldown storage cd = proposerCooldown[msg.sender];
        if (cd.pending && block.timestamp < cd.unlockTime) revert CooldownPending(cd.unlockTime);
        cd.pending = true;
        cd.unlockTime = (block.timestamp + withdrawalDelay).toUint64();
        emit WithdrawRequested(msg.sender, true, cd.unlockTime);
    }

    function requestWithdrawBuilder() external {
        if (builderDeposit[msg.sender] == 0) revert NotDeposited();
        Cooldown storage cd = builderCooldown[msg.sender];
        if (cd.pending && block.timestamp < cd.unlockTime) revert CooldownPending(cd.unlockTime);
        cd.pending = true;
        cd.unlockTime = (block.timestamp + withdrawalDelay).toUint64();
        emit WithdrawRequested(msg.sender, false, cd.unlockTime);
    }

    function finalizeWithdrawProposer() external {
        Cooldown storage cd = proposerCooldown[msg.sender];
        if (!cd.pending) revert NoCooldown();
        if (block.timestamp < cd.unlockTime) revert CooldownPending(cd.unlockTime);
        uint256 amt = proposerDeposit[msg.sender];
        if (amt == 0) revert NothingToWithdraw();
        proposerDeposit[msg.sender] = 0;
        cd.pending = false;
        cd.unlockTime = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "transfer failed");
        emit WithdrawFinalized(msg.sender, true, amt);
    }

    function finalizeWithdrawBuilder() external {
        Cooldown storage cd = builderCooldown[msg.sender];
        if (!cd.pending) revert NoCooldown();
        if (block.timestamp < cd.unlockTime) revert CooldownPending(cd.unlockTime);
        uint256 amt = builderDeposit[msg.sender];
        if (amt == 0) revert NothingToWithdraw();
        builderDeposit[msg.sender] = 0;
        cd.pending = false;
        cd.unlockTime = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "transfer failed");
        emit WithdrawFinalized(msg.sender, false, amt);
    }

    // --------------------------- Commitments ---------------------------
    /**
     * @notice Proposer posts a commitment root for a slot (on-chain).
     */
    function postCommitment(uint64 slot, bytes32 root) external {
        if (proposerDeposit[msg.sender] == 0) revert NotDeposited();
        commitments[msg.sender][slot] = Commitment({root: root, timestamp: block.timestamp.toUint64()});
        emit CommitmentPosted(msg.sender, slot, root);
    }

    /**
     * @notice Anyone can record a proposer’s signed commitment (EIP-191 fallback).
     * @dev Signature over keccak256(abi.encode(prefix, deploymentDomain, proposer, slot, root)), then eth-signed.
     */
    function recordSignedCommitment191(
        address proposer,
        uint64 slot,
        bytes32 root,
        bytes calldata sig
    ) external {
        bytes32 inner = keccak256(abi.encode(
            SIGNED_COMMITMENT_PREFIX,
            deploymentDomain,
            proposer,
            slot,
            root
        ));
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
        address rec = _recover(ethHash, sig);
        if (rec != proposer) revert InvalidSignature();
        _recordCommitment(proposer, slot, root, false);
    }

    /**
     * @notice Anyone can record a proposer’s signed commitment (EIP-712 typed data).
     * @dev StructHash = keccak256(abi.encode(COMMITMENT_TYPEHASH, proposer, slot, root))
     *      Digest = keccak256("\x19\x01" || domainSeparator || structHash)
     */
    function recordSignedCommitment712(
        address proposer,
        uint64 slot,
        bytes32 root,
        bytes calldata sig
    ) external {
        bytes32 structHash = keccak256(abi.encode(
            COMMITMENT_TYPEHASH,
            proposer,
            slot,
            root
        ));
        bytes32 digest = _hashTypedDataV4(structHash);
        address rec = _recover(digest, sig);
        if (rec != proposer) revert InvalidSignature();
        _recordCommitment(proposer, slot, root, true);
    }

    function _recordCommitment(address proposer, uint64 slot, bytes32 root, bool eip712) internal {
        Commitment storage c = commitments[proposer][slot];
        if (c.root != bytes32(0) && c.root != root) {
            // Conflict: keep first seen on-chain record to avoid signature churn
            revert UnknownCommitment();
        }
        if (c.root == bytes32(0)) {
            commitments[proposer][slot] = Commitment({root: root, timestamp: block.timestamp.toUint64()});
            emit CommitmentRecordedFromSig(proposer, slot, root, msg.sender, eip712);
        }
    }

    // --------------------------- Builder Announcements ---------------------------
    function announceHeader(
        uint64 slot,
        bytes32 header,
        uint96 bidWei,
        bool hasConditionalTx
    ) external {
        if (builderDeposit[msg.sender] < minBuilderDeposit) revert NotDeposited();
        Announcement storage a = announcements[msg.sender][slot][header];
        a.header = header;
        a.slot = slot;
        a.bidWei = bidWei;
        a.hasConditionalTx = hasConditionalTx;
        a.timestamp = block.timestamp.toUint64();
        emit HeaderAnnounced(msg.sender, slot, header, bidWei, hasConditionalTx);
    }

    function getAnnouncement(address builder, uint64 slot, bytes32 header) external view returns (Announcement memory) {
        return announcements[builder][slot][header];
    }

    // --------------------------- Fraud proofs ---------------------------
    /**
     * @notice Slash a proposer who produced a block not matching ANY committed header for a slot.
     * @param reporter The builder (or any address) submitting the proof; rewarded from slashed funds.
     * @param proposer The accused proposer.
     * @param slot     The slot in question.
     * @param producedHeader The header hash the proposer actually produced.
     * @param commitmentRoot  The root of the committed header set (must match committed one or be backed by sig).
     * @param membershipProof Encoded proof that `producedHeader` is NOT in the set (verifier decides format).
     * @param proposerProof   Encoded proof linking (proposer, slot) -> producedHeader on the consensus layer.
     * @param signedCommitmentSig Optional proposer signature if the root wasn’t posted on-chain (EIP-712 digest expected).
     * @param sigIsEip712 true if signedCommitmentSig is EIP-712, false if it is EIP-191.
     */
    function proveProposerMismatch(
        address reporter,
        address proposer,
        uint64 slot,
        bytes32 producedHeader,
        bytes32 commitmentRoot,
        bytes calldata membershipProof,
        bytes calldata proposerProof,
        bytes calldata signedCommitmentSig,
        bool sigIsEip712
    ) external {
        // Verify producer actually proposed `producedHeader` at `slot`
        if (!verifier.verifyProposedBlockHeader(proposer, slot, producedHeader, proposerProof)) {
            revert VerifierRejected();
        }

        // Ensure we have a recognized commitment root: either posted on-chain, or recoverable from signature
        bytes32 committed = commitments[proposer][slot].root;
        if (committed == bytes32(0)) {
            if (signedCommitmentSig.length == 0) revert UnknownCommitment();
            address rec;
            if (sigIsEip712) {
                bytes32 structHash = keccak256(abi.encode(
                    COMMITMENT_TYPEHASH,
                    proposer,
                    slot,
                    commitmentRoot
                ));
                bytes32 digest = _hashTypedDataV4(structHash);
                rec = _recover(digest, signedCommitmentSig);
            } else {
                bytes32 inner = keccak256(abi.encode(
                    SIGNED_COMMITMENT_PREFIX,
                    deploymentDomain,
                    proposer,
                    slot,
                    commitmentRoot
                ));
                bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
                rec = _recover(ethHash, signedCommitmentSig);
            }
            if (rec != proposer) revert InvalidSignature();
            committed = commitmentRoot;
        } else {
            if (committed != commitmentRoot) revert UnknownCommitment();
        }

        // Prove NON-membership of producedHeader in committed set
        if (!verifier.verifyHeaderInSet(committed, producedHeader, membershipProof, /*expectMember=*/false)) {
            revert VerifierRejected();
        }

        // Compute slash
        uint256 bal = proposerDeposit[proposer];
        require(bal > 0, "no collateral");
        uint256 slashAmt = (bal * proposerSlashBps) / 10000;
        if (slashAmt == 0) return; // nothing to slash
        proposerDeposit[proposer] = bal - slashAmt; // partial slashing retains remainder

        // Distribute
        uint256 toReporter = (slashAmt * proposerFraudReporterBps) / 10000;
        uint256 distributed = toReporter;
        if (toReporter > 0) rewards[reporter] += toReporter;
        uint256 leftover = slashAmt - distributed;
        if (leftover > 0) treasuryAccrued += leftover; // sink remainder to treasury

        emit ProposerSlashed(proposer, slot, producedHeader, committed, reporter, slashAmt, proposerDeposit[proposer]);
    }

    /**
     * @notice Slash a builder who revealed/constructed an invalid block for a header at a slot.
     */
    function slashBuilderInvalidBlock(
        address reporter,
        address builder,
        uint64 slot,
        bytes32 header,
        address affectedProposer,
        bytes calldata invalidProof
    ) external {
        if (!verifier.verifyBuilderInvalidBlock(builder, slot, header, invalidProof)) {
            revert VerifierRejected();
        }
        uint256 bal = builderDeposit[builder];
        require(bal > 0, "no collateral");
        uint256 slashAmt = (bal * builderSlashBps) / 10000;
        if (slashAmt == 0) return;
        builderDeposit[builder] = bal - slashAmt;

        uint256 toProposer = (slashAmt * builderFraudProposerBps) / 10000;
        uint256 toReporter = (slashAmt * builderFraudReporterBps) / 10000;

        uint256 distributed = 0;
        if (toProposer > 0) { rewards[affectedProposer] += toProposer; distributed += toProposer; }
        if (toReporter > 0) { rewards[reporter] += toReporter; distributed += toReporter; }
        uint256 leftover = slashAmt - distributed;
        if (leftover > 0) treasuryAccrued += leftover;

        emit BuilderSlashed(builder, slot, header, affectedProposer, reporter, slashAmt, builderDeposit[builder]);
    }

    // --------------------------- Rewards (pull payments) ---------------------------
    function withdrawRewards() external {
        uint256 amt = rewards[msg.sender];
        if (amt == 0) revert NothingToWithdraw();
        rewards[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "transfer failed");
        emit RewardsWithdrawn(msg.sender, amt);
    }

    // --------------------------- Views & helpers ---------------------------
    function isActiveProposer(address a) external view returns (bool) {
        return proposerDeposit[a] >= minProposerDeposit;
    }

    function isActiveBuilder(address a) external view returns (bool) {
        return builderDeposit[a] >= minBuilderDeposit;
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparator;
    }

    function hashCommitment(address proposer, uint64 slot, bytes32 root) external view returns (bytes32 digest) {
        bytes32 structHash = keccak256(abi.encode(COMMITMENT_TYPEHASH, proposer, slot, root));
        return _hashTypedDataV4(structHash);
    }

    function _hashTypedDataV4(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", _domainSeparator, structHash));
    }

    function _recover(bytes32 hash, bytes memory sig) private pure returns (address) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (v < 27) v += 27;
        require(v == 27 || v == 28, "bad v");
        return ecrecover(hash, v, r, s);
    }

    // Receive ETH
    receive() external payable {}
}

// ============================================================================
//                                MockVerifier
// ============================================================================
contract MockVerifier is IVerifier {
    address public owner;
    error NotOwner();

    constructor() { owner = msg.sender; }
    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }

    // Ground truth mappings to drive tests
    // (proposer, slot) -> produced header
    mapping(address => mapping(uint64 => bytes32)) public produced;

    // (builder, slot, header) -> invalid?
    mapping(address => mapping(uint64 => mapping(bytes32 => bool))) public invalidBlock;

    // For membership checks we implement a toy scheme:
    // commitmentRoot = keccak256(abi.encodePacked("member:", header)) means header is IN the set
    // any other root => header is NOT in the set (obviously insecure; for local tests only)

    function setProduced(address proposer, uint64 slot, bytes32 header) external onlyOwner {
        produced[proposer][slot] = header;
    }

    function setInvalid(address builder, uint64 slot, bytes32 header, bool isInvalid) external onlyOwner {
        invalidBlock[builder][slot][header] = isInvalid;
    }

    function verifyProposedBlockHeader(
        address proposer,
        uint64 slot,
        bytes32 producedHeader,
        bytes calldata /*proof*/
    ) external view returns (bool) {
        return produced[proposer][slot] == producedHeader;
    }

    function verifyHeaderInSet(
        bytes32 commitmentRoot,
        bytes32 header,
        bytes calldata /*proof*/,
        bool expectMember
    ) external pure returns (bool) {
        bytes32 memberRoot = keccak256(abi.encodePacked("member:", header));
        bool isMember = (commitmentRoot == memberRoot);
        return expectMember ? isMember : !isMember;
    }

    function verifyBuilderInvalidBlock(
        address builder,
        uint64 slot,
        bytes32 header,
        bytes calldata /*proof*/
    ) external view returns (bool) {
        return invalidBlock[builder][slot][header];
    }
}
