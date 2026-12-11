// Test cases for berite.solidity.delegatecall-input (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";

contract Wallet {
    address public owner;
    address public implementation;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function forward(address target, bytes calldata data) external {
        // ruleid: berite.solidity.delegatecall-input
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }

    function run(address lib, bytes memory data) public returns (bytes memory) {
        // ruleid: berite.solidity.delegatecall-input
        return Address.functionDelegateCall(lib, data);
    }

    function upgradeAndCall(address next, bytes calldata data) external onlyOwner {
        implementation = next;
        // ok: berite.solidity.delegatecall-input
        (bool ok, ) = next.delegatecall(data);
        require(ok);
    }

    function exec(address target, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        // ok: berite.solidity.delegatecall-input
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }

    function proxy(bytes calldata data) external {
        // ok: berite.solidity.delegatecall-input
        (bool ok, ) = implementation.delegatecall(data);
        require(ok);
    }

    function _delegate(address target, bytes memory data) internal {
        // ok: berite.solidity.delegatecall-input
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }
}
