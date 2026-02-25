// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Morse Test Pack — intentionally vulnerable.
 * Do not deploy.
 *
 * Expected checklist:
 * - Critical: reentrancy withdrawAll, missing access control sweep
 * - High: tx.origin setOwner, unchecked call forward
 * - Medium: weak randomness roll, DoS distribute loop
 * - Low: missing events deposit, rounding pricePerUnit
 */
contract MorseTestPack {
    mapping(address => uint256) public balanceOf;

    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // LOW: missing deposit event (harder to monitor/account for off-chain).
    function deposit() external payable {
        require(msg.value > 0, "zero");
        balanceOf[msg.sender] += msg.value;
    }

    // CRITICAL: reentrancy — interaction before effects.
    function withdrawAll() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "zero");

        // Interaction first (bad)
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");

        // Effects last (bad)
        balanceOf[msg.sender] = 0;
    }

    // HIGH: auth uses tx.origin.
    function setOwner(address newOwner) external {
        require(tx.origin == owner, "origin");
        require(newOwner != address(0), "zero");
        owner = newOwner;
    }

    // CRITICAL: missing access control — anyone can sweep contract funds.
    function sweep(address payable to, uint256 amount) external {
        require(to != address(0), "zero");
        // No onlyOwner.
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "sweep failed");
    }

    // HIGH: unchecked call return value.
    function forward(address payable to, bytes calldata data) external payable {
        // Intentionally ignoring success.
        to.call{value: msg.value}(data);
    }

    // MEDIUM: weak randomness.
    function roll(uint256 modulo) external view returns (uint256) {
        require(modulo > 0, "mod");
        return uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, blockhash(block.number - 1)))) % modulo;
    }

    // MEDIUM: potential DoS by gas exhaustion / griefing in unbounded loop.
    function distribute(address payable[] calldata recipients, uint256 amountEach) external {
        require(recipients.length > 0, "none");
        for (uint256 i = 0; i < recipients.length; i++) {
            // External call inside loop.
            (bool ok, ) = recipients[i].call{value: amountEach}("");
            require(ok, "pay failed");
        }
    }

    // LOW: rounding/truncation may misprice.
    function pricePerUnit(uint256 total, uint256 units) external pure returns (uint256) {
        require(units != 0, "units");
        // Integer division rounds down.
        return total / units;
    }

    receive() external payable {}
}
