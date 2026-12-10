// Test cases for berite.solidity.weak-randomness (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Lottery {
    address[] public players;
    uint256 public roundEnd;

    function pickWinner() external {
        // ruleid: berite.solidity.weak-randomness
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))) % players.length;
        payable(players[index]).transfer(address(this).balance);
    }

    function roll() external view returns (uint256) {
        // ruleid: berite.solidity.weak-randomness
        return uint256(blockhash(block.number - 1)) % 6 + 1;
    }

    function seedNext() external {
        // ruleid: berite.solidity.weak-randomness
        uint256 seed = uint256(keccak256(abi.encode(block.timestamp, msg.sender)));
        roundEnd = seed;
    }

    function day() external view returns (uint256) {
        // ok: berite.solidity.weak-randomness
        return block.timestamp % 1 days;
    }

    function isOpen() external view returns (bool) {
        // ok: berite.solidity.weak-randomness
        uint256 deadline = block.timestamp + 1 hours;
        return deadline > roundEnd;
    }

    function slot(bytes32 key) external pure returns (uint256) {
        // ok: berite.solidity.weak-randomness
        return uint256(keccak256(abi.encode(key))) % 16;
    }
}
