// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {BN254} from "solidity-bn254/BN254.sol";

/// @notice Fiat-Shamir utilities matching `repos/whir-evm/src/fs_utils.rs`.
///
/// Both absorb (`next*`) and squeeze (`squeeze*`) operations chain the prior
/// state into every step:
///
///     absorb:  newState = keccak256(state || data)
///     squeeze: c_0 = keccak256(state); c_i = keccak256(c_{i-1});
///              newState = c_{n-1}
///
/// This Merkle-Damgård chain keeps the full transcript history mixed into
/// the state and ensures consecutive squeezes never alias.
library EVMFs {
    uint256 public constant R_MOD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function checkPow(bytes calldata transcript, uint256 cur, bytes32 state, uint256 powBits)
        external
        pure
        returns (uint256, bytes32)
    {
        // Squeeze the PoW challenge from the current state and advance state
        // to that challenge — matches the squeeze rule.
        bytes32 challenge = hash(state);
        bytes8 nonce = bytes8(transcript[cur:cur + 8]);
        bytes32 res = hashChallengeAndNonce(challenge, nonce);
        require(uint256(res) < uint256(1) << (256 - powBits));
        // Now absorb the 8-byte nonce into the (post-squeeze) state.
        state = chain8Bytes(challenge, nonce);
        cur += 8;
        return (cur, state);
    }

    function hashChallengeAndNonce(bytes32 challenge, bytes8 nonce) private pure returns (bytes32) {
        bytes32 res;
        assembly ("memory-safe") {
            mstore(0x00, challenge)
            mstore(0x20, nonce)
            res := keccak256(0x00, 0x28)
        }
        return res;
    }

    /// @dev keccak256(prevState || nonce)  — Merkle-Damgård absorb of the
    ///      8-byte nonce after a squeeze that produced `prevState`.
    function chain8Bytes(bytes32 prevState, bytes8 nonce) private pure returns (bytes32) {
        bytes32 res;
        assembly ("memory-safe") {
            mstore(0x00, prevState)
            mstore(0x20, nonce)
            res := keccak256(0x00, 0x28)
        }
        return res;
    }

    function hash(bytes32 value) private pure returns (bytes32) {
        bytes32 res;
        assembly ("memory-safe") {
            mstore(0x00, value)
            res := keccak256(0x00, 0x20)
        }
        return res;
    }

    /// @dev keccak256(prevState || data) — generic Merkle-Damgård absorb.
    function chain(bytes32 prevState, bytes32 data) private pure returns (bytes32) {
        bytes32 res;
        assembly ("memory-safe") {
            mstore(0x00, prevState)
            mstore(0x20, data)
            res := keccak256(0x00, 0x40)
        }
        return res;
    }

    /// @notice Squeeze a single scalar challenge.  Returns the advanced state
    ///         alongside the challenge so callers can keep the chain going.
    function squeezeScalars1(bytes32 state) external pure returns (bytes32 newState, BN254.ScalarField scalar) {
        newState = hash(state);
        scalar = BN254.ScalarField.wrap(uint256(newState));
    }

    /// @notice Squeeze `n` ranged challenges (used by stir).  State advances
    ///         to the last challenge in the chain.
    function squeezeRangedUints(bytes32 state, uint256 n, uint256 max)
        external
        pure
        returns (bytes32 newState, uint256[] memory challenges)
    {
        challenges = new uint256[](n);
        if (n == 0) return (state, challenges);
        assembly {
            let challengesStart := add(challenges, 0x20)
            let challenge := state

            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                mstore(0x00, challenge)
                challenge := keccak256(0x00, 0x20)
                let modR := mod(challenge, R_MOD)
                mstore(add(challengesStart, mul(0x20, i)), mod(modR, max))
            }

            newState := challenge
        }
    }

    /// @notice Squeeze `n` scalar challenges.  State advances to the last
    ///         challenge in the chain.
    function squeezeScalars(bytes32 state, uint32 n)
        external
        pure
        returns (bytes32 newState, BN254.ScalarField[] memory challenges)
    {
        challenges = new BN254.ScalarField[](n);
        if (n == 0) return (state, challenges);
        bytes32 challengeBytes = hash(state);
        challenges[0] = BN254.ScalarField.wrap(uint256(challengeBytes));
        for (uint32 i = 1; i < n; i++) {
            challengeBytes = hash(challengeBytes);
            challenges[i] = BN254.ScalarField.wrap(uint256(challengeBytes));
        }
        newState = challengeBytes;
    }

    function bytesToScalar(bytes calldata scalar) private pure returns (BN254.ScalarField) {
        return BN254.ScalarField.wrap(uint256(bytes32(scalar)));
    }

    /// @notice Outputs next 32-byte chunk and folds it into the chained state.
    function nextBytes32(bytes calldata transcript, uint256 cur, bytes32 state)
        external
        pure
        returns (uint256 curNew, bytes32 newState, bytes32 value)
    {
        value = bytes32(transcript[cur:cur + 32]);
        newState = chain(state, value);
        curNew = cur + 32;
    }

    /// @notice Outputs next `n` bytes and folds them into the chained state.
    function nextBytes(bytes calldata transcript, uint256 cur, uint128 n, bytes32 state)
        external
        pure
        returns (uint256 curNew, bytes32 newState, bytes memory data)
    {
        data = transcript[cur:cur + n];
        // chain(state, keccak256(data))-equivalent via raw concat
        bytes memory buf = bytes.concat(abi.encodePacked(state), data);
        newState = keccak256(buf);
        curNew = cur + n;
    }

    /// @notice Read one scalar from the transcript and chain into state.
    function nextScalars1(bytes calldata transcript, uint256 cur, bytes32 state)
        external
        pure
        returns (uint256 curNew, bytes32 newState, BN254.ScalarField[] memory)
    {
        BN254.ScalarField[] memory res = new BN254.ScalarField[](1);
        res[0] = bytesToScalar(transcript[cur:cur + 32]);

        newState = chain(state, bytes32(transcript[cur:cur + 32]));
        curNew = cur + 32;
        return (curNew, newState, res);
    }

    /// @notice Read three scalars (one sumcheck round-poly triple) and chain
    ///         them as a SINGLE 96-byte block into state.
    function nextScalars3(bytes memory transcript, uint256 cur, bytes32 state)
        external
        pure
        returns (uint256 curNew, bytes32 newState, BN254.ScalarField val1, BN254.ScalarField val2, BN254.ScalarField val3)
    {
        assembly ("memory-safe") {
            let bytesPtr := add(transcript, 0x20)
            bytesPtr := add(bytesPtr, cur)
            curNew := add(cur, 96)

            // Build [state || 96 bytes of transcript] in scratch+freemem and hash.
            // Use the free memory pointer as a small buffer of length 128.
            let buf := mload(0x40)
            mstore(buf, state)
            mstore(add(buf, 0x20), mload(bytesPtr))
            mstore(add(buf, 0x40), mload(add(bytesPtr, 0x20)))
            mstore(add(buf, 0x60), mload(add(bytesPtr, 0x40)))
            newState := keccak256(buf, 0x80)

            val1 := mod(mload(bytesPtr), R_MOD)
            val2 := mod(mload(add(bytesPtr, 0x20)), R_MOD)
            val3 := mod(mload(add(bytesPtr, 0x40)), R_MOD)
        }
    }

    /// @notice Read `n` scalars and chain the [state || n*32 bytes] block into state.
    function nextScalars(bytes memory transcript, uint256 cur, uint128 n, bytes32 state)
        external
        pure
        returns (uint256 newCur, bytes32 newState, BN254.ScalarField[] memory scalars)
    {
        scalars = new BN254.ScalarField[](n);
        assembly ("memory-safe") {
            let scalarsPtr := add(scalars, 0x20)
            let transcriptPtr := add(add(transcript, 0x20), cur)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                mstore(scalarsPtr, mod(mload(transcriptPtr), R_MOD))
                scalarsPtr := add(scalarsPtr, 0x20)
                transcriptPtr := add(transcriptPtr, 0x20)
            }
            newCur := add(cur, mul(n, 32))

            // Build [state || n*32 bytes] in a fresh buffer and hash.
            let dataLen := mul(n, 0x20)
            let bufLen := add(0x20, dataLen)
            let buf := mload(0x40)
            mstore(buf, state)
            // copy n*32 bytes from transcript[cur..] into buf+0x20
            let src := add(add(transcript, 0x20), cur)
            let dst := add(buf, 0x20)
            for { let off := 0 } lt(off, dataLen) { off := add(off, 0x20) } {
                mstore(add(dst, off), mload(add(src, off)))
            }
            newState := keccak256(buf, bufLen)
            // bump the free memory pointer past our scratch buffer
            mstore(0x40, add(buf, bufLen))
        }
    }
}
