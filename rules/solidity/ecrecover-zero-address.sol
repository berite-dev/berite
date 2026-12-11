// Test cases for berite.solidity.ecrecover-zero-address (opengrep --test). AGPL-3.0, see LICENSE.
// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.20;

contract Permit {
    address public signer;
    mapping(bytes32 => bool) public used;

    function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        // ruleid: berite.solidity.ecrecover-zero-address
        address who = ecrecover(hash, v, r, s);
        require(who == signer, "bad signature");
        used[hash] = true;
    }

    function claimDirect(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        // ruleid: berite.solidity.ecrecover-zero-address
        require(ecrecover(hash, v, r, s) == signer, "bad signature");
        used[hash] = true;
    }

    function claimChecked(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        // ok: berite.solidity.ecrecover-zero-address
        address who = ecrecover(hash, v, r, s);
        require(who != address(0) && who == signer, "bad signature");
        used[hash] = true;
    }

    function claimIf(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        // ok: berite.solidity.ecrecover-zero-address
        address who = ecrecover(hash, v, r, s);
        if (who == address(0)) revert();
        require(who == signer);
        used[hash] = true;
    }

    function recover(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        // ok: berite.solidity.ecrecover-zero-address
        address who = ecrecover(hash, v, r, s);
        return who;
    }

    function claimSelf(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        // ok: berite.solidity.ecrecover-zero-address
        require(msg.sender == ecrecover(hash, v, r, s), "bad signature");
        used[hash] = true;
    }
}

contract PermitTest is Test {
    function testRecover(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public {
        // ok: berite.solidity.ecrecover-zero-address
        address who = ecrecover(hash, v, r, s);
        assertEq(who, vm.addr(1));
    }
}
