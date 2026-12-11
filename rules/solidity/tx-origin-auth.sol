// Test cases for berite.solidity.tx-origin-auth (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => bool) public admins;

    constructor() {
        owner = msg.sender;
    }

    function withdrawAll(address payable to) external {
        // ruleid: berite.solidity.tx-origin-auth
        require(tx.origin == owner, "not owner");
        to.transfer(address(this).balance);
    }

    function setOwner(address next) external {
        // ruleid: berite.solidity.tx-origin-auth
        if (owner != tx.origin) revert();
        owner = next;
    }

    function addAdmin(address a) external {
        // ruleid: berite.solidity.tx-origin-auth
        require(admins[tx.origin]);
        admins[a] = true;
    }

    function onlyHumans() external view returns (bool) {
        // ok: berite.solidity.tx-origin-auth
        require(tx.origin == msg.sender, "no contracts");
        return true;
    }

    function safeWithdraw(address payable to) external {
        // ok: berite.solidity.tx-origin-auth
        require(msg.sender == owner, "not owner");
        to.transfer(address(this).balance);
    }
}
