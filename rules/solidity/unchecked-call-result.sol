// Test cases for berite.solidity.unchecked-call-result (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Payout {
    mapping(address => uint256) public owed;
    event Paid(address to, bool ok);

    function payAll(address payable to, uint256 amount) external {
        // ruleid: berite.solidity.unchecked-call-result
        to.call{value: amount}("");
        // ruleid: berite.solidity.unchecked-call-result
        to.send(amount);
        // ruleid: berite.solidity.unchecked-call-result
        to.call{value: amount, gas: 5000}("");
        // ruleid: berite.solidity.unchecked-call-result
        address(to).call(abi.encodeWithSignature("notify()"));
        // ruleid: berite.solidity.unchecked-call-result
        (bool sent, ) = to.call{value: amount}("");
        // ruleid: berite.solidity.unchecked-call-result
        bool sent2 = to.send(amount);
    }

    function payChecked(address payable to, uint256 amount) external returns (bool) {
        // ok: berite.solidity.unchecked-call-result
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "transfer failed");
        // ok: berite.solidity.unchecked-call-result
        (bool ok2, bytes memory ret) = to.call(abi.encodeWithSignature("notify()"));
        if (!ok2) revert();
        // ok: berite.solidity.unchecked-call-result
        require(to.send(amount));
        // ok: berite.solidity.unchecked-call-result
        if (!to.send(amount)) {
            owed[to] += amount;
        }
        // ok: berite.solidity.unchecked-call-result
        bool ok3 = to.send(amount);
        emit Paid(to, ok3);
        // ok: berite.solidity.unchecked-call-result
        (bool ok4, ) = to.call{value: amount}("");
        return ok4;
    }

    function relay(address to, bytes calldata data) external returns (bool, bytes memory) {
        // ok: berite.solidity.unchecked-call-result
        return to.call{value: msg.value}(data);
    }
}

contract PayoutTest is Test {
    function testPay(address to) public {
        // ok: berite.solidity.unchecked-call-result
        to.call{value: 1}("");
    }
}
