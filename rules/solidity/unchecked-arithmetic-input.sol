// Test cases for berite.solidity.unchecked-arithmetic-input (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Token {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function transfer(address to, uint256 amount) external returns (bool) {
        unchecked {
            // ruleid: berite.solidity.unchecked-arithmetic-input
            balanceOf[msg.sender] -= amount;
            // ruleid: berite.solidity.unchecked-arithmetic-input
            balanceOf[to] = balanceOf[to] + amount;
        }
        return true;
    }

    function batch(address[] calldata to, uint256 each) public {
        unchecked {
            // ruleid: berite.solidity.unchecked-arithmetic-input
            uint256 total = to.length * each;
            balanceOf[msg.sender] -= total;
        }
    }

    function transferChecked(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        unchecked {
            // ok: berite.solidity.unchecked-arithmetic-input
            balanceOf[msg.sender] -= amount;
        }
        balanceOf[to] += amount;
        return true;
    }

    function sum(uint256[] calldata xs) external pure returns (uint256 s) {
        for (uint256 i = 0; i < xs.length; ) {
            s += xs[i];
            unchecked {
                // ok: berite.solidity.unchecked-arithmetic-input
                ++i;
            }
        }
    }

    function mint(uint256 amount) external {
        // ok: berite.solidity.unchecked-arithmetic-input
        totalSupply += amount;
    }

    function _burn(address from, uint256 amount) internal {
        unchecked {
            // ok: berite.solidity.unchecked-arithmetic-input
            balanceOf[from] -= amount;
        }
    }
}
