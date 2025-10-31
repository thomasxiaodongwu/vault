// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// ============ Minimal ERC20 Interface ============
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function decimals() external view returns (uint8);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function approve(address spender, uint256 value) external returns (bool);
}

// ============ Sig Lib ============
library Sig {
    function recover(bytes32 digest, bytes memory signature) internal pure returns (address signer) {
        require(signature.length == 65, "sig:badlen");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }
        signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "sig:recover");
    }
}

// ============ Roles / Config ============
contract BaseRoles {
    address public owner;
    address public guardian;
    address public riskAuthority;      // 风控签名者
    address public feeTreasury;        // 手续费接收
    address public executor;           // 单执行器（可扩展为白名单）

    event RoleUpdated(string role, address account);

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    modifier onlyGuardian() { require(msg.sender == guardian || msg.sender == owner, "guardian"); _; }

    constructor(address _owner, address _guardian, address _risk, address _fee, address _exec) {
        require(_owner != address(0) && _guardian != address(0) && _risk != address(0) && _fee != address(0), "zero");
        owner = _owner;
        guardian = _guardian;
        riskAuthority = _risk;
        feeTreasury = _fee;
        executor = _exec;
    }

    function setExecutor(address a) external onlyOwner { executor = a; emit RoleUpdated("executor", a); }
    function setRiskAuthority(address a) external onlyOwner { require(a != address(0), "zero"); riskAuthority = a; emit RoleUpdated("risk", a); }
    function setFeeTreasury(address a) external onlyOwner { require(a != address(0), "zero"); feeTreasury = a; emit RoleUpdated("fee", a); }
    function setGuardian(address a) external onlyOwner { require(a != address(0), "zero"); guardian = a; emit RoleUpdated("guardian", a); }
}

// ============ BaseVault (Generic) ============
abstract contract BaseVault is BaseRoles {
    IERC20 public immutable asset;     // Vault 管理的唯一代币
    bool public paused;

    // 手续费参数（对结算阶段的 fee 做硬上限）
    uint256 public feeBpsCap = 100;    // 1.00% 上限（可调整）
    uint256 public constant MAX_BPS = 10_000;

    // 用户内部余额（可用）
    mapping(address => uint256) public balance;

    // 风控 nonce 防重
    mapping(bytes32 => bool) public usedRiskNonce;

    // 冻结记录
    struct Frozen {
        address user;
        uint256 amountCap;   // 冻结上限（最大可消费）
        uint64  deadline;    // 超时后可解冻
        bool    consumed;    // 幂等标记（已消费）
        address refundTo;    // 剩余额度退回地址（通常 = user）
    }
    mapping(bytes32 => Frozen) public frozenByOrder; // orderId => Frozen

    // 事件
    event Paused(bool paused);
    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);
    event FrozenEvt(bytes32 indexed orderId, address indexed user, uint256 amountCap, uint64 deadline, address refundTo);
    event Consumed(bytes32 indexed orderId, address indexed user, uint256 spend);
    event Unfrozen(bytes32 indexed orderId, address indexed user, uint256 refundAmount);
    event Settled(
        bytes32 indexed orderId,
        address indexed user,
        uint256 toUserAmount,
        uint256 feeAmount,
        uint256 surplusRefund
    );
    event FeeBpsCapUpdated(uint256 newCap);

    modifier notPaused() { require(!paused, "paused"); _; }

    constructor(
        address _asset,
        address _owner,
        address _guardian,
        address _risk,
        address _fee,
        address _exec
    ) BaseRoles(_owner, _guardian, _risk, _fee, _exec) {
        require(_asset != address(0), "asset zero");
        asset = IERC20(_asset);
    }

    // ---- Admin ----
    function pause(bool p) external onlyGuardian {
        paused = p;
        emit Paused(p);
    }

    function setFeeBpsCap(uint256 capBps) external onlyGuardian {
        require(capBps <= 500, "cap too high"); // 5% 硬限制
        feeBpsCap = capBps;
        emit FeeBpsCapUpdated(capBps);
    }

    // ---- User IO ----
    // 标准存入：将代币转入 Vault，并增加内部余额
    function deposit(uint256 amount) external notPaused {
        require(amount > 0, "amount=0");
        require(asset.transferFrom(msg.sender, address(this), amount), "transferFrom");
        balance[msg.sender] += amount;
        emit Deposited(msg.sender, amount);
    }

    // 提取：从内部余额扣减并转出代币
    function withdraw(uint256 amount) external notPaused {
        require(amount > 0, "amount=0");
        require(balance[msg.sender] >= amount, "insufficient");
        balance[msg.sender] -= amount;
        require(asset.transfer(msg.sender, amount), "transfer");
        emit Withdrawn(msg.sender, amount);
    }

    // ---- Freeze / Consume / Settle ----
    // 冻结：由任意外部账户提交，但需 riskAuthority 对订单签名
    // digest = keccak256(abi.encodePacked(
    //   uint256(chainid), address(this), bytes32("freeze"),
    //   orderId, user, amountCap, deadline, refundTo, riskNonce
    // ))
    function freeze(
        bytes32 orderId,
        address user,
        uint256 amountCap,
        uint64  deadline,
        address refundTo,
        bytes32 riskNonce,
        bytes calldata sig
    ) external notPaused {
        require(user != address(0), "user=0");
        require(refundTo != address(0), "refundTo=0");
        require(amountCap > 0, "cap=0");
        require(deadline > block.timestamp, "expired");
        require(frozenByOrder[orderId].user == address(0), "order exists");
        require(!usedRiskNonce[riskNonce], "nonce used");
        require(balance[user] >= amountCap, "insufficient");

        bytes32 digest = keccak256(abi.encodePacked(
            uint256(block.chainid),
            address(this),
            bytes32("freeze"),
            orderId,
            user,
            amountCap,
            deadline,
            refundTo,
            riskNonce
        ));
        address signer = Sig.recover(digest, sig);
        require(signer == riskAuthority, "risk sig");

        usedRiskNonce[riskNonce] = true;
        balance[user] -= amountCap; // 冻结扣减可用余额
        frozenByOrder[orderId] = Frozen({
            user: user,
            amountCap: amountCap,
            deadline: deadline,
            consumed: false,
            refundTo: refundTo
        });

        emit FrozenEvt(orderId, user, amountCap, deadline, refundTo);
    }

    // 仅执行器可消费。默认策略：将可消费额度授权给执行器（approve），执行器再去路由。
    // 如果你更希望“推送”给执行器，也可改成 transfer 到执行器托管地址。
    function consumeFrozen(bytes32 orderId, uint256 spendAmount) external notPaused returns (uint256) {
        require(msg.sender == executor, "exec only");
        Frozen storage f = frozenByOrder[orderId];
        require(f.user != address(0), "order !found");
        require(!f.consumed, "order consumed");
        require(block.timestamp <= f.deadline, "order expired");
        require(spendAmount > 0 && spendAmount <= f.amountCap, "bad spend");

        f.consumed = true;

        // 将 spendAmount 授权给执行器，由执行器在后续交易中消费
        // 注意：某些 ERC20 的 approve 需要先清零再设置，安全起见先清零
        require(asset.approve(msg.sender, 0), "approve reset");
        require(asset.approve(msg.sender, spendAmount), "approve spend");

        emit Consumed(orderId, f.user, spendAmount);
        return spendAmount;
    }

    // 解冻：订单未消费即可解冻（超时或主动撤单都可）
    function unfreeze(bytes32 orderId) external notPaused {
        Frozen memory f = frozenByOrder[orderId];
        require(f.user != address(0), "order !found");
        require(!f.consumed, "already consumed");
        // 允许任何人触发，资金退回到记录的 refundTo（通常是用户）
        delete frozenByOrder[orderId];
        balance[f.refundTo] += f.amountCap;
        emit Unfrozen(orderId, f.user, f.amountCap);
    }

    // 结算：由执行器在成交后调用，完成账务闭环
    // 参数语义：
    // - orderId：原冻结订单
    // - toUserAmount：成交产出需要计入用户的数量（入账可用余额）
    // - feeAmount：本次手续费（必须 <= feeBpsCap 对应上限）
    // - surplusRefund：未用完的冻结额度，退回 refundTo（例如 spend < amountCap）
    //
    // 约束：
    // - 结算只能使用一次；必须对应已消费的订单；
    // - Fee 上限约束：feeAmount <= (toUserAmount * feeBpsCap / MAX_BPS) 或者由执行策略自己计算；
    //   为通用性，这里采用“绝对额 + 上限校验”方式：以 toUserAmount 为基数做上限校验。
    function settle(
        bytes32 orderId,
        uint256 toUserAmount,
        uint256 feeAmount,
        uint256 surplusRefund
    ) external notPaused {
        require(msg.sender == executor, "exec only");
        Frozen memory f = frozenByOrder[orderId];
        require(f.user != address(0), "order !found");
        require(f.consumed, "not consumed");

        // 基本校验（可根据你的业务放宽/收紧）
        // 上限：fee <= cap% * toUserAmount
        if (toUserAmount > 0 && feeBpsCap > 0) {
            uint256 feeMax = (toUserAmount * feeBpsCap) / MAX_BPS;
            require(feeAmount <= feeMax, "fee too high");
        } else {
            require(feeAmount == 0, "fee>0 while no output");
        }

        // 入账给用户
        if (toUserAmount > 0) {
            balance[f.user] += toUserAmount;
        }

        // 手续费转出到 feeTreasury（直接从 Vault 余额转出）
        if (feeAmount > 0) {
            require(asset.transfer(feeTreasury, feeAmount), "fee transfer");
        }

        // 剩余额度退回内部余额
        if (surplusRefund > 0) {
            // 限制 surplusRefund 不超过 amountCap
            require(surplusRefund <= f.amountCap, "surplus>cap");
            balance[f.refundTo] += surplusRefund;
        }

        // 清理订单
        delete frozenByOrder[orderId];

        emit Settled(orderId, f.user, toUserAmount, feeAmount, surplusRefund);
    }

    // 可选：结算并直接把产出代币打到用户外部地址，而非内部记账
    // 警告：这样会改变链上对账模型，建议仅在确需自托管模式时启用。
    function settleAndTransferToUser(
        bytes32 orderId,
        address receiver,
        uint256 toUserAmount,
        uint256 feeAmount,
        uint256 surplusRefund
    ) external notPaused {
        require(receiver != address(0), "recv=0");
        require(msg.sender == executor, "exec only");

        Frozen memory f = frozenByOrder[orderId];
        require(f.user != address(0) && f.consumed, "invalid order");

        if (toUserAmount > 0 && feeBpsCap > 0) {
            uint256 feeMax = (toUserAmount * feeBpsCap) / MAX_BPS;
            require(feeAmount <= feeMax, "fee too high");
        } else {
            require(feeAmount == 0, "fee>0 while no output");
        }

        if (feeAmount > 0) {
            require(asset.transfer(feeTreasury, feeAmount), "fee transfer");
        }
        if (toUserAmount > 0) {
            require(asset.transfer(receiver, toUserAmount), "user transfer");
        }
        if (surplusRefund > 0) {
            require(surplusRefund <= f.amountCap, "surplus>cap");
            balance[f.refundTo] += surplusRefund;
        }

        delete frozenByOrder[orderId];
        emit Settled(orderId, f.user, toUserAmount, feeAmount, surplusRefund);
    }

    // 执行器辅助：手动清零授权，避免残留 allowance
    function clearExecutorAllowance() external {
        require(msg.sender == executor || msg.sender == owner, "no auth");
        asset.approve(executor, 0);
    }

    // 查询帮助
    function availableOf(address user) external view returns (uint256) {
        return balance[user];
    }

    function frozenInfo(bytes32 orderId) external view returns (Frozen memory) {
        return frozenByOrder[orderId];
    }
}

// ============ StableVault / MemeVault Specific ============
contract StableVault is BaseVault {
    constructor(
        address stableToken,
        address _owner,
        address _guardian,
        address _risk,
        address _fee,
        address _exec
    ) BaseVault(stableToken, _owner, _guardian, _risk, _fee, _exec) {}
}

contract MemeVault is BaseVault {
    constructor(
        address memeToken,
        address _owner,
        address _guardian,
        address _risk,
        address _fee,
        address _exec
    ) BaseVault(memeToken, _owner, _guardian, _risk, _fee, _exec) {}
}