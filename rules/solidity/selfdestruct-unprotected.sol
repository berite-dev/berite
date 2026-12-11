// Test cases for berite.solidity.selfdestruct-unprotected (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Killable {
    address public owner;
    error NotOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function close() external {
        // ruleid: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(msg.sender));
    }

    function shutdown(address payable to) public nonReentrant {
        // ruleid: berite.solidity.selfdestruct-unprotected
        selfdestruct(to);
    }

    function closeOwner() external onlyOwner {
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }

    function closeChecked() external {
        require(msg.sender == owner, "not owner");
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }

    function closeIf() external {
        if (msg.sender != owner) revert NotOwner();
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }

    function closeRole() public onlyRole(ADMIN_ROLE) {
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }

    function closeHelper() external {
        _checkOwner();
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }

    function _close() internal {
        // ok: berite.solidity.selfdestruct-unprotected
        selfdestruct(payable(owner));
    }
}
