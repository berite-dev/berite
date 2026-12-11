// Test cases for berite.solidity.reentrancy (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Bank {
    mapping(address => uint256) public balances;
    mapping(address => Account) public accounts;
    struct Account { uint256 amount; uint256 since; }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        // ruleid: berite.solidity.reentrancy
        balances[msg.sender] = 0;
    }

    function withdrawPart(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        payable(msg.sender).call{value: amount}("");
        // ruleid: berite.solidity.reentrancy
        balances[msg.sender] -= amount;
    }

    function close() external {
        (bool ok, ) = msg.sender.call{value: accounts[msg.sender].amount}("");
        require(ok);
        // ruleid: berite.solidity.reentrancy
        delete accounts[msg.sender];
    }

    function withdrawSafe() external {
        uint256 amount = balances[msg.sender];
        // ok: berite.solidity.reentrancy
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }

    function withdrawGuarded() external nonReentrant {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        // ok: berite.solidity.reentrancy
        balances[msg.sender] = 0;
    }

    function withdrawTransfer() external {
        uint256 amount = balances[msg.sender];
        payable(msg.sender).transfer(amount);
        // ok: berite.solidity.reentrancy
        balances[msg.sender] = 0;
    }
}
