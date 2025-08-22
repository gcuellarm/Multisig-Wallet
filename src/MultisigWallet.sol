// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "../lib/openzeppelin-contracts/contracts/access/AccessControl.sol";

/// @title Multisignature Wallet
/// @notice A wallet that requires multiple confirmations to execute transactions
/// @dev Implements a reentrancy-protected multisig wallet with role-based access control
contract MultisigWallet is AccessControl {
    /// @dev Reentrancy guard state variable
    bool private _notEntered = true;
    /// @notice Role identifier for administrators
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    
    /// @notice Role identifier for wallet owners
    bytes32 public constant OWNER_ROLE = keccak256("OWNER_ROLE");
    
    /// @notice Array of owner addresses
    address[] public owners;
    
    /// @notice Number of confirmations required for a transaction to execute
    uint256 public requiredConfirmations;
    
    /// @notice Total number of transactions ever created
    uint256 public totalTransactions;
    
    /// @notice Structure to store transaction information
    /// @dev Contains all details for a transaction in the multisig wallet
    struct Transaction {
        /// @notice Destination address for the transaction
        address to;
        /// @notice Amount of ether to be sent
        uint256 value;
        /// @notice Transaction data payload
        bytes data;
        /// @notice Whether the transaction has been executed
        bool executed;
        /// @notice Whether the transaction has been cancelled
        bool cancelled;
        /// @notice Number of confirmations received
        uint256 confirmations;
        /// @notice Address that submitted the transaction
        address submitter;
    }

    /// @notice Mapping from transaction ID => owner => confirmation status
    mapping(uint256 => mapping(address => bool)) public confirmations;
    
    /// @notice Mapping from transaction ID => transaction struct
    mapping(uint256 => Transaction) public transactions;

    /// @notice Emitted when a transaction is submitted
    /// @param _transactionId ID of the submitted transaction
    /// @param _to Destination address
    /// @param _value Amount of ether
    /// @param _data Transaction data payload
    event TransactionSubmitted(uint256 indexed _transactionId, address indexed _to, uint256 _value, bytes _data);
    
    /// @notice Emitted when a transaction is confirmed by an owner
    /// @param _transactionId ID of the confirmed transaction
    /// @param _owner Address of the confirming owner
    event TransactionConfirmed(uint256 indexed _transactionId, address indexed _owner);
    
    /// @notice Emitted when a transaction is executed
    /// @param _transactionId ID of the executed transaction
    event TransactionExecuted(uint256 indexed _transactionId);
    
    /// @notice Emitted when a transaction confirmation is revoked
    /// @param _transactionId ID of the transaction
    /// @param _owner Address of the owner revoking confirmation
    event TransactionRevoked(uint256 indexed _transactionId, address indexed _owner);
    
    /// @notice Emitted when the contract receives ether
    /// @param _from Address that sent ether
    /// @param _value Amount of ether received
    event DepositReceived(address indexed _from, uint256 _value);
    
    /// @notice Emitted when a transaction confirmation is revoked
    /// @param _transactionId ID of the transaction
    /// @param _owner Address of the owner revoking confirmation
    event ConfirmationRevoked(uint256 indexed _transactionId, address indexed _owner);
    
    /// @notice Emitted when a transaction is cancelled
    /// @param _transactionId ID of the cancelled transaction
    /// @param _canceller Address of the account that cancelled the transaction
    event TransactionCancelled(uint256 indexed _transactionId, address indexed _canceller);
    
    /// @notice Emitted when the owner list is updated
    /// @param _owners Array of owner addresses
    event OwnersUpdated(address[] _owners);

    /// @notice Modifiers
    
    /// @notice Prevents reentrancy attacks
    /// @dev Ensures that a function cannot be called recursively
    modifier nonReentrant() {
        // Check that we're not in a reentrant call
        require(_notEntered, "ReentrancyGuard: reentrant call");
        // Mark as entering the function
        _notEntered = false;
        // Execute the function
        _;
        // Mark as exiting the function
        _notEntered = true;
    }

    /// @notice Initializes the multisig wallet
    /// @param _owners Array of owner addresses
    constructor(address[] memory _owners) {
        require(_owners.length > 0, "Owners array cannot be empty");
        
        // Set up admin role
        _grantRole(ADMIN_ROLE, msg.sender);
        
        // Set up owners
        for (uint i = 0; i < _owners.length; i++) {
            _grantRole(OWNER_ROLE, _owners[i]);
        }
        
        // Store owners in array for additional functionality
        owners = _owners;

        if(_owners.length > 1){
            requiredConfirmations = _owners.length -1;
        }
        if(_owners.length == 1){
            requiredConfirmations = 1;
        }
    }

    /// @notice Submits a new transaction to the wallet
    /// @param _to Destination address
    /// @param _value Amount of ether to send
    /// @param _data Transaction data payload
    /// @return transactionId ID of the submitted transaction
    function submitTransaction(address _to, uint256 _value, bytes memory _data) public onlyRole(OWNER_ROLE) returns (uint256 transactionId) {
        require(_to != address(0), "Invalid destination address");
        require(_value > 0, "Invalid transaction value");
        
        totalTransactions++;
        transactionId = totalTransactions;
        
        transactions[transactionId] = Transaction({
            to: _to,
            value: _value,
            data: _data,
            executed: false,
            cancelled: false,
            confirmations: 0,
            submitter: msg.sender
        });

        emit TransactionSubmitted(transactionId, _to, _value, _data);
        
        return transactionId;
    }

    /// @notice Checks if a transaction is confirmed by a specific owner
    /// @param _transactionId Transaction ID
    /// @param _owner Owner address
    /// @return True if the transaction is confirmed by the owner
    function isConfirmedBy(uint256 _transactionId, address _owner) public view returns (bool) {
        return confirmations[_transactionId][_owner];
    }

    /// @notice Checks if a transaction has enough confirmations
    /// @param _transactionId Transaction ID
    /// @return True if the transaction has reached required confirmations
    function isConfirmed(uint256 _transactionId) public view returns (bool) {
        return transactions[_transactionId].confirmations >= requiredConfirmations;
    }
    
    /// @notice Confirms a transaction
    /// @param _transactionId Transaction ID
    function confirmTransaction(uint256 _transactionId) public onlyRole(OWNER_ROLE) {
        // Verify that the transaction exists
        require(_transactionId > 0 && _transactionId <= totalTransactions, "Transaction does not exist");
        require(!transactions[_transactionId].executed, "Transaction already executed");
        require(!transactions[_transactionId].cancelled, "Transaction was cancelled");
        // Verify that the sender has not already confirmed this transaction
        require(!isConfirmedBy(_transactionId, msg.sender), "Transaction already confirmed by sender");
        
        // Record the confirmation
        confirmations[_transactionId][msg.sender] = true;
        transactions[_transactionId].confirmations++;
        
        if (transactions[_transactionId].confirmations >= requiredConfirmations) {
            executeTransaction(_transactionId);
        }
        
        emit TransactionConfirmed(_transactionId, msg.sender);
    }


    /// @notice Gets the number of confirmations for a transaction
    /// @param _transactionId Transaction ID
    /// @return Number of confirmations
    function getConfirmationCount(uint256 _transactionId) public view returns (uint256) {
        return transactions[_transactionId].confirmations;
    }

    /// @notice Gets the owner addresses that confirmed a transaction
    /// @param _transactionId Transaction ID
    /// @return Array of confirming owner addresses
    function getConfirmations(uint256 _transactionId) public view returns (address[] memory) {
        address[] memory confirmedOwners = new address[](transactions[_transactionId].confirmations);
        uint256 count = 0;
        
        for (uint256 i = 0; i < owners.length; i++) {
            if (isConfirmedBy(_transactionId, owners[i])) {
                confirmedOwners[count] = owners[i];
                count++;
            }
        }
        
        return confirmedOwners;
    }
    
    /// @notice Executes a confirmed transaction
    /// @param _transactionId Transaction ID
    function executeTransaction(uint256 _transactionId) public nonReentrant onlyRole(ADMIN_ROLE) {
        // Verify that the transaction exists
        require(_transactionId > 0 && _transactionId <= totalTransactions, "Transaction does not exist");
        require(!transactions[_transactionId].executed, "Transaction already executed");
        require(!transactions[_transactionId].cancelled, "Transaction was cancelled");
        // Verify that there are enough unique confirmations
        require(isConfirmed(_transactionId), "Not enough confirmations");
        
        Transaction storage transaction = transactions[_transactionId];
        
        // Mark as executed before external interaction (checks-effects-interactions pattern)
        transaction.executed = true;
        
        // Emit event before external interaction
        emit TransactionExecuted(_transactionId);
        
        // External interaction - last operation
        (bool success, ) = transaction.to.call{value: transaction.value}(transaction.data);
        require(success, "Transaction execution failed");
    }

    /// @notice Revokes a confirmation for a transaction
    /// @param _transactionId Transaction ID
    function revokeConfirmation(uint256 _transactionId) public onlyRole(OWNER_ROLE) {
        // Verify that the transaction exists
        require(_transactionId > 0 && _transactionId <= totalTransactions, "Transaction does not exist");
        require(!transactions[_transactionId].executed, "Transaction already executed");
        require(!transactions[_transactionId].cancelled, "Transaction was cancelled");
        // Verify that the sender has confirmed this transaction
        require(isConfirmedBy(_transactionId, msg.sender), "Transaction not confirmed by sender");
        
        // Remove the confirmation
        confirmations[_transactionId][msg.sender] = false;
        transactions[_transactionId].confirmations--;
        
        emit TransactionRevoked(_transactionId, msg.sender);
        emit ConfirmationRevoked(_transactionId, msg.sender);
    }

    
    /// @notice Cancels a transaction
    /// @param _transactionId Transaction ID
    /// @dev Can only be called by an admin or the submitter
    function cancelTransaction(uint256 _transactionId) public {
        Transaction storage transaction = transactions[_transactionId];
        
        // Only admin or submitter can cancel
        require(hasRole(ADMIN_ROLE, msg.sender) || transaction.submitter == msg.sender, 
                "Only admin or submitter can cancel transaction");
        
        // Cannot be already executed or cancelled
        require(!transaction.executed, "Transaction already executed");
        require(!transaction.cancelled, "Transaction already cancelled");
        
        // Mark as cancelled
        transaction.cancelled = true;
        
        // Emit cancellation event
        emit TransactionCancelled(_transactionId, msg.sender);
    }

    /// @notice Adds a new owner to the wallet
    /// @param _owner Address of the new owner
    function addOwner(address _owner) public onlyRole(ADMIN_ROLE) {
        require(_owner != address(0), "Invalid owner address");
        require(_owner != msg.sender, "Cannot add self");
        
        _grantRole(OWNER_ROLE, _owner);
        owners.push(_owner);
        emit OwnersUpdated(owners);
    }

    /// @notice Removes an owner from the wallet
    /// @param _owner Address of the owner to remove
    function deleteOwner(address _owner) public onlyRole(ADMIN_ROLE) {
        require(_owner != address(0), "Invalid owner address");
        require(_owner != msg.sender, "Cannot delete self");
        
        _revokeRole(OWNER_ROLE, _owner);

        for (uint i = 0; i < owners.length; i++) {
            if (owners[i] == _owner) {
                owners[i] = owners[owners.length - 1];
                owners.pop();
                break;
            }
        }
        
        emit OwnersUpdated(owners);
    }

    /// @notice Returns the list of owner addresses
    /// @return Array of owner addresses
    function getOwners() public view returns (address[] memory) {
        return owners;
    }

    /// @notice Allows the contract to receive Ether
    /// @dev Emits a DepositReceived event
    receive() external payable {
        emit DepositReceived(msg.sender, msg.value);
    }
        

    
}
