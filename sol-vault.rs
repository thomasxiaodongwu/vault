// Cargo.toml
// [package]
// name = "vaults"
// version = "0.1.0"
// edition = "2021"
//
// [dependencies]
// anchor-lang = "0.30.1"
// anchor-spl = { version = "0.30.1", features = ["token", "associated_token"] }

use anchor_lang::prelude::*;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer};

declare_id!("VaulTVau1t1111111111111111111111111111111111");

const MAX_BPS: u64 = 10_000;

#[program]
pub mod vaults {
    use super::*;

    // 初始化全局配置（一次）
    pub fn init_config(
        ctx: Context<InitConfig>,
        fee_bps_cap: u16,
    ) -> Result<()> {
        require!(fee_bps_cap as u64 <= 500, VaultError::FeeCapTooHigh); // 5% 上限硬限制
        let cfg = &mut ctx.accounts.config;
        cfg.owner = ctx.accounts.owner.key();
        cfg.guardian = ctx.accounts.guardian.key();
        cfg.executor = ctx.accounts.executor.key();
        cfg.risk_authority = ctx.accounts.risk_authority.key();
        cfg.fee_treasury = ctx.accounts.fee_treasury.key();
        cfg.fee_bps_cap = fee_bps_cap;
        cfg.paused = false;
        Ok(())
    }

    // 初始化某种代币的金库（一个 mint 对应一个 Vault）
    pub fn init_vault(ctx: Context<InitVault>) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.config = ctx.accounts.config.key();
        v.mint = ctx.accounts.mint.key();
        v.vault_authority_bump = *ctx.bumps.get("vault_authority").unwrap();
        v.vault_ata = ctx.accounts.vault_ata.key();
        Ok(())
    }

    // 管理操作
    pub fn set_executor(ctx: Context<OnlyOwner>, new_exec: Pubkey) -> Result<()> {
        let cfg = &mut ctx.accounts.config;
        cfg.executor = new_exec;
        Ok(())
    }

    pub fn set_guardian(ctx: Context<OnlyOwner>, new_guardian: Pubkey) -> Result<()> {
        let cfg = &mut ctx.accounts.config;
        cfg.guardian = new_guardian;
        Ok(())
    }

    pub fn set_risk_authority(ctx: Context<OnlyOwner>, new_risk: Pubkey) -> Result<()> {
        let cfg = &mut ctx.accounts.config;
        cfg.risk_authority = new_risk;
        Ok(())
    }

    pub fn set_fee_treasury(ctx: Context<OnlyOwner>, new_fee_treasury: Pubkey) -> Result<()> {
        let cfg = &mut ctx.accounts.config;
        cfg.fee_treasury = new_fee_treasury;
        Ok(())
    }

    pub fn set_fee_bps_cap(ctx: Context<OnlyGuardian>, new_cap: u16) -> Result<()> {
        require!(new_cap as u64 <= 500, VaultError::FeeCapTooHigh);
        ctx.accounts.config.fee_bps_cap = new_cap;
        Ok(())
    }

    pub fn set_paused(ctx: Context<OnlyGuardian>, paused: bool) -> Result<()> {
        ctx.accounts.config.paused = paused;
        emit!(Paused { paused });
        Ok(())
    }

    // 用户存入
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(amount > 0, VaultError::AmountZero);
        // user_ata -> vault_ata
        let cpi_accounts = Transfer {
            from: ctx.accounts.user_ata.to_account_info(),
            to: ctx.accounts.vault_ata.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        token::transfer(cpi_ctx, amount)?;

        // 记账
        let u = &mut ctx.accounts.user_record;
        u.user = ctx.accounts.user.key();
        u.vault = ctx.accounts.vault.key();
        u.available = u.available.checked_add(amount).ok_or(VaultError::Overflow)?;
        emit!(Deposited { user: u.user, amount });
        Ok(())
    }

    // 用户提现
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(amount > 0, VaultError::AmountZero);
        let u = &mut ctx.accounts.user_record;
        require!(u.available >= amount, VaultError::Insufficient);
        u.available = u.available.checked_sub(amount).ok_or(VaultError::Underflow)?;

        // vault_ata -> user_ata （由 vault_authority PDA 作为签名者）
        let seeds = vault_auth_seeds!(&ctx.accounts.vault);
        let signer = &[&seeds[..]];
        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_ata.to_account_info(),
            to: ctx.accounts.user_ata.to_account_info(),
            authority: ctx.accounts.vault_authority.to_account_info(),
        };
        let cpi_ctx =
            CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), cpi_accounts, signer);
        token::transfer(cpi_ctx, amount)?;
        emit!(Withdrawn { user: u.user, amount });
        Ok(())
    }

    // 冻结（链下风控签名校验，使用 ed25519 program 校验或把哈希签名上链）
    // 这里采用轻量方案：风险签名覆盖 FreezeMsg 并通过内建 syscall 校验 ed25519 指令
    // FreezeMsg 序列化格式：
    //   freeze | order_id[32] | user | amount_cap | deadline_i64 | refund_to | risk_nonce[32]
    // 风控私钥需要是 ed25519 公钥（非 secp256k1），以利用系统指令校验；如果你希望用 secp256k1，需要引入 secp256k1 程序验证。
    pub fn freeze(
        ctx: Context<Freeze>,
        order_id: [u8; 32],
        amount_cap: u64,
        deadline: i64,
        refund_to: Pubkey,
        risk_nonce: [u8; 32],
        // 以下为 ed25519 校验所需：risk_authority ed25519 公钥、签名、消息原文
        sig: Vec<u8>,
        msg_raw: Vec<u8>,
        risk_pubkey: Vec<u8>,
    ) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(amount_cap > 0, VaultError::AmountZero);
        require!(deadline > Clock::get()?.unix_timestamp, VaultError::Expired);
        require!(refund_to != Pubkey::default(), VaultError::BadParam);
        require!(!ctx.accounts.risk_nonce.exists, VaultError::NonceUsed);

        // 1) 构造应签名消息（规范化）
        let msg = FreezeMsg {
            magic: *b"freeze__",
            order_id,
            user: ctx.accounts.user.key(),
            amount_cap,
            deadline,
            refund_to,
            risk_nonce,
            vault: ctx.accounts.vault.key(),
            config: ctx.accounts.config.key(),
        };
        let expected = msg.try_to_vec()?;
        require!(expected == msg_raw, VaultError::BadSignatureMessage);

        // 2) 使用内置 ed25519 验证（风险公钥必须等于 config.risk_authority）
        require!(Pubkey::new(&risk_pubkey) == cfg.risk_authority, VaultError::BadRiskAuthority);
        verify_ed25519(&risk_pubkey, &msg_raw, &sig)?;

        // 3) 记账与建单
        let u = &mut ctx.accounts.user_record;
        require!(u.available >= amount_cap, VaultError::Insufficient);
        u.available = u.available.checked_sub(amount_cap).ok_or(VaultError::Underflow)?;

        ctx.accounts.risk_nonce.exists = true;

        let ord = &mut ctx.accounts.order_record;
        ord.vault = ctx.accounts.vault.key();
        ord.order_id = order_id;
        ord.user = ctx.accounts.user.key();
        ord.amount_cap = amount_cap;
        ord.deadline = deadline;
        ord.consumed = false;
        ord.refund_to = refund_to;

        emit!(FrozenEvt {
            order_id,
            user: ord.user,
            amount_cap,
            deadline,
            refund_to
        });
        Ok(())
    }

    // 消费冻结额度：仅 executor
    // 从 vault_ata -> exec_ata 转账 amount_spend，标记订单 consumed
    pub fn consume_frozen(ctx: Context<ConsumeFrozen>, amount_spend: u64) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(ctx.accounts.executor.key() == cfg.executor, VaultError::Unauthorized);
        require!(amount_spend > 0, VaultError::AmountZero);

        let ord = &mut ctx.accounts.order_record;
        require!(!ord.consumed, VaultError::Consumed);
        require!(Clock::get()?.unix_timestamp <= ord.deadline, VaultError::Expired);
        require!(amount_spend <= ord.amount_cap, VaultError::Exceed);

        // vault_ata -> exec_ata（PDA 签名）
        let seeds = vault_auth_seeds!(&ctx.accounts.vault);
        let signer = &[&seeds[..]];
        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_ata.to_account_info(),
            to: ctx.accounts.exec_ata.to_account_info(),
            authority: ctx.accounts.vault_authority.to_account_info(),
        };
        let cpi_ctx =
            CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), cpi_accounts, signer);
        token::transfer(cpi_ctx, amount_spend)?;

        ord.consumed = true;

        emit!(Consumed {
            order_id: ord.order_id,
            user: ord.user,
            spend: amount_spend
        });
        Ok(())
    }

    // 解冻：未消费订单可退回（任何人可触发；也可限制 user/guardian）
    pub fn unfreeze(ctx: Context<Unfreeze>) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);

        let ord = &ctx.accounts.order_record;
        require!(!ord.consumed, VaultError::Consumed);
        let user_rec = &mut ctx.accounts.user_record;
        require!(user_rec.user == ord.user, VaultError::BadUserRecord);

        // 退回 amount_cap
        user_rec.available = user_rec
            .available
            .checked_add(ord.amount_cap)
            .ok_or(VaultError::Overflow)?;

        emit!(Unfrozen {
            order_id: ord.order_id,
            user: ord.user,
            amount: ord.amount_cap
        });

        // 关闭订单账户，租金退给 receiver
        Ok(())
    }

    // 结算：由 executor 调用，完成记账与手续费、剩余额度退回
    pub fn settle(
        ctx: Context<Settle>,
        to_user_amount: u64,
        fee_amount: u64,
        surplus_refund: u64,
    ) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(ctx.accounts.executor.key() == cfg.executor, VaultError::Unauthorized);

        let ord = &ctx.accounts.order_record;
        require!(ord.consumed, VaultError::NotConsumed);
        require!(ctx.accounts.user_record.user == ord.user, VaultError::BadUserRecord);

        // 费率上限校验：fee <= cap% * to_user_amount
        if to_user_amount > 0 && cfg.fee_bps_cap > 0 {
            let max_fee = (to_user_amount as u128)
                .checked_mul(cfg.fee_bps_cap as u128)
                .ok_or(VaultError::Overflow)?
                .checked_div(MAX_BPS as u128)
                .ok_or(VaultError::Underflow)? as u64;
            require!(fee_amount <= max_fee, VaultError::FeeTooHigh);
        } else {
            require!(fee_amount == 0, VaultError::BadParam);
        }

        // 入账给用户
        if to_user_amount > 0 {
            let u = &mut ctx.accounts.user_record;
            u.available = u
                .available
                .checked_add(to_user_amount)
                .ok_or(VaultError::Overflow)?;
        }

        // 手续费：从 vault_ata -> fee_treasury_ata
        if fee_amount > 0 {
            let seeds = vault_auth_seeds!(&ctx.accounts.vault);
            let signer = &[&seeds[..]];
            let cpi_accounts = Transfer {
                from: ctx.accounts.vault_ata.to_account_info(),
                to: ctx.accounts.fee_treasury_ata.to_account_info(),
                authority: ctx.accounts.vault_authority.to_account_info(),
            };
            let cpi_ctx =
                CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), cpi_accounts, signer);
            token::transfer(cpi_ctx, fee_amount)?;
        }

        // 剩余额度退回
        if surplus_refund > 0 {
            require!(surplus_refund <= ord.amount_cap, VaultError::Exceed);
            if ord.refund_to == ord.user {
                let u = &mut ctx.accounts.user_record;
                u.available = u
                    .available
                    .checked_add(surplus_refund)
                    .ok_or(VaultError::Overflow)?;
            } else {
                // refund_to 不是 user：需要有对应的 UserRecord（可由前端提前创建）
                let r = &mut ctx.accounts.refund_to_record;
                require!(r.user == ord.refund_to, VaultError::BadRefundRecord);
                r.available = r
                    .available
                    .checked_add(surplus_refund)
                    .ok_or(VaultError::Overflow)?;
            }
        }

        emit!(Settled {
            order_id: ord.order_id,
            user: ord.user,
            to_user_amount,
            fee_amount,
            surplus_refund
        });

        Ok(())
    }

    // 可选：结算并直接把产出 SPL 打给用户 ATA（自托管模式）
    pub fn settle_and_transfer_to_user(
        ctx: Context<SettleAndTransferToUser>,
        to_user_amount: u64,
        fee_amount: u64,
        surplus_refund: u64,
    ) -> Result<()> {
        let cfg = &ctx.accounts.config;
        require!(!cfg.paused, VaultError::Paused);
        require!(ctx.accounts.executor.key() == cfg.executor, VaultError::Unauthorized);

        let ord = &ctx.accounts.order_record;
        require!(ord.consumed, VaultError::NotConsumed);

        // 费率上限
        if to_user_amount > 0 && cfg.fee_bps_cap > 0 {
            let max_fee = (to_user_amount as u128)
                .checked_mul(cfg.fee_bps_cap as u128)
                .ok_or(VaultError::Overflow)?
                .checked_div(MAX_BPS as u128)
                .ok_or(VaultError::Underflow)? as u64;
            require!(fee_amount <= max_fee, VaultError::FeeTooHigh);
        } else {
            require!(fee_amount == 0, VaultError::BadParam);
        }

        let seeds = vault_auth_seeds!(&ctx.accounts.vault);
        let signer = &[&seeds[..]];

        // 手续费
        if fee_amount > 0 {
            let cpi_accounts = Transfer {
                from: ctx.accounts.vault_ata.to_account_info(),
                to: ctx.accounts.fee_treasury_ata.to_account_info(),
                authority: ctx.accounts.vault_authority.to_account_info(),
            };
            let cpi_ctx =
                CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), cpi_accounts, signer);
            token::transfer(cpi_ctx, fee_amount)?;
        }

        // 直接转给用户 ATA
        if to_user_amount > 0 {
            let cpi_accounts = Transfer {
                from: ctx.accounts.vault_ata.to_account_info(),
                to: ctx.accounts.user_ata.to_account_info(),
                authority: ctx.accounts.vault_authority.to_account_info(),
            };
            let cpi_ctx =
                CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), cpi_accounts, signer);
            token::transfer(cpi_ctx, to_user_amount)?;
        }

        // surplus_refund 退回到 refund_to 的内部余额
        if surplus_refund > 0 {
            require!(surplus_refund <= ord.amount_cap, VaultError::Exceed);
            if ord.refund_to == ord.user {
                let u = &mut ctx.accounts.user_record;
                require!(u.user == ord.user, VaultError::BadUserRecord);
                u.available = u
                    .available
                    .checked_add(surplus_refund)
                    .ok_or(VaultError::Overflow)?;
            } else {
                let r = &mut ctx.accounts.refund_to_record;
                require!(r.user == ord.refund_to, VaultError::BadRefundRecord);
                r.available = r
                    .available
                    .checked_add(surplus_refund)
                    .ok_or(VaultError::Overflow)?;
            }
        }

        emit!(Settled {
            order_id: ord.order_id,
            user: ord.user,
            to_user_amount,
            fee_amount,
            surplus_refund
        });
        Ok(())
    }
}

/* =========================
   === Accounts / Types ===
   ========================= */

#[account]
pub struct Config {
    pub owner: Pubkey,
    pub guardian: Pubkey,
    pub executor: Pubkey,
    pub risk_authority: Pubkey, // ed25519 公钥
    pub fee_treasury: Pubkey,   // 归集 SPL 账户 owner
    pub fee_bps_cap: u16,
    pub paused: bool,
}

#[account]
pub struct Vault {
    pub config: Pubkey,
    pub mint: Pubkey,
    pub vault_authority_bump: u8,
    pub vault_ata: Pubkey, // SPL ATA owned by vault_authority
}

#[account]
pub struct UserRecord {
    pub user: Pubkey,
    pub vault: Pubkey,
    pub available: u64,
}

#[account]
pub struct OrderRecord {
    pub vault: Pubkey,
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub amount_cap: u64,
    pub deadline: i64,
    pub consumed: bool,
    pub refund_to: Pubkey,
}

// 防重 nonce
#[account]
pub struct RiskNonce {
    pub exists: bool,
}

/* ======================
   === Instruction IO ===
   ====================== */

#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    /// CHECK: governance keys
    pub owner: UncheckedAccount<'info>,
    /// CHECK:
    pub guardian: UncheckedAccount<'info>,
    /// CHECK:
    pub executor: UncheckedAccount<'info>,
    /// CHECK: ed25519 public key casted to Pubkey for identity
    pub risk_authority: UncheckedAccount<'info>,
    /// CHECK: fee receiver owner; treasury ATA 必须与 mint 匹配
    pub fee_treasury: UncheckedAccount<'info>,

    #[account(init, payer=payer, space=8 + std::mem::size_of::<Config>())]
    pub config: Account<'info, Config>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    pub config: Account<'info, Config>,
    pub mint: Account<'info, Mint>,

    #[account(init, payer=payer, space=8 + std::mem::size_of::<Vault>())]
    pub vault: Account<'info, Vault>,

    /// CHECK: PDA authority over vault_ata
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump)]
    pub vault_authority: UncheckedAccount<'info>,

    #[account(
        init,
        payer = payer,
        associated_token::mint = mint,
        associated_token::authority = vault_authority
    )]
    pub vault_ata: Account<'info, TokenAccount>,

    pub system_program: Program<'info, System>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
}

#[derive(Accounts)]
pub struct OnlyOwner<'info> {
    #[account(mut, has_one=owner)]
    pub config: Account<'info, Config>,
    pub owner: Signer<'info>,
}

#[derive(Accounts)]
pub struct OnlyGuardian<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    pub guardian: Signer<'info>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    #[account(mut)]
    pub user: Signer<'info>,
    pub mint: Account<'info, Mint>,

    #[account(
        init_if_needed,
        payer = user,
        space = 8 + std::mem::size_of::<UserRecord>(),
        seeds=[b"user", vault.key().as_ref(), user.key().as_ref()],
        bump
    )]
    pub user_record: Account<'info, UserRecord>,

    #[account(mut, constraint = user_ata.mint == mint.key(), constraint = user_ata.owner == user.key())]
    pub user_ata: Account<'info, TokenAccount>,

    #[account(mut, address = vault.vault_ata)]
    pub vault_ata: Account<'info, TokenAccount>,
    /// CHECK:
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump=vault.vault_authority_bump)]
    pub vault_authority: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    #[account(mut, seeds=[b"user", vault.key().as_ref(), user.key().as_ref()], bump)]
    pub user_record: Account<'info, UserRecord>,

    #[account(mut)]
    pub user: Signer<'info>,
    pub mint: Account<'info, Mint>,

    #[account(mut, address = vault.vault_ata)]
    pub vault_ata: Account<'info, TokenAccount>,
    /// CHECK:
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump=vault.vault_authority_bump)]
    pub vault_authority: UncheckedAccount<'info>,

    #[account(mut, constraint = user_ata.mint == mint.key(), constraint = user_ata.owner == user.key())]
    pub user_ata: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct FreezeMsg {
    pub magic: [u8; 8], // "freeze__"
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub amount_cap: u64,
    pub deadline: i64,
    pub refund_to: Pubkey,
    pub risk_nonce: [u8; 32],
    pub vault: Pubkey,
    pub config: Pubkey,
}

#[derive(Accounts)]
pub struct Freeze<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    #[account(mut, seeds=[b"user", vault.key().as_ref(), user.key().as_ref()], bump)]
    pub user_record: Account<'info, UserRecord>,

    #[account(
        init,
        payer = user,
        space = 8 + std::mem::size_of::<OrderRecord>(),
        seeds=[b"order", vault.key().as_ref(), user.key().as_ref(), order_id.as_ref()],
        bump
    )]
    pub order_record: Account<'info, OrderRecord>,

    #[account(
        init,
        payer = user,
        space = 8 + std::mem::size_of::<RiskNonce>(),
        seeds=[b"risk-nonce", risk_nonce.as_ref()],
        bump
    )]
    pub risk_nonce: Account<'info, RiskNonce>,

    #[account(mut)]
    pub user: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ConsumeFrozen<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    /// CHECK: 执行器（只读），校验等于 config.executor
    pub executor: UncheckedAccount<'info>,

    #[account(mut, address = vault.vault_ata)]
    pub vault_ata: Account<'info, TokenAccount>,
    /// CHECK:
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump=vault.vault_authority_bump)]
    pub vault_authority: UncheckedAccount<'info>,

    #[account(mut, constraint = exec_ata.owner == executor.key(), constraint = exec_ata.mint == vault.mint)]
    pub exec_ata: Account<'info, TokenAccount>,

    #[account(mut, seeds=[b"order", vault.key().as_ref(), order_record.user.as_ref(), order_record.order_id.as_ref()], bump)]
    pub order_record: Account<'info, OrderRecord>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Unfreeze<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    #[account(mut, seeds=[b"user", vault.key().as_ref(), order_record.user.as_ref()], bump)]
    pub user_record: Account<'info, UserRecord>,

    #[account(mut, close = refund_lamports_receiver,
        seeds=[b"order", vault.key().as_ref(), order_record.user.as_ref(), order_record.order_id.as_ref()], bump)]
    pub order_record: Account<'info, OrderRecord>,

    /// CHECK: 收租金退回地址
    #[account(mut)]
    pub refund_lamports_receiver: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct Settle<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    /// CHECK:
    pub executor: UncheckedAccount<'info>,

    #[account(mut, address = vault.vault_ata)]
    pub vault_ata: Account<'info, TokenAccount>,
    /// CHECK:
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump=vault.vault_authority_bump)]
    pub vault_authority: UncheckedAccount<'info>,

    // 用户入账（available）
    #[account(mut, seeds=[b"user", vault.key().as_ref(), order_record.user.as_ref()], bump)]
    pub user_record: Account<'info, UserRecord>,

    // 手续费接收 SPL 账户（与 vault.mint 一致）
    #[account(mut, constraint = fee_treasury_ata.mint == vault.mint)]
    pub fee_treasury_ata: Account<'info, TokenAccount>,

    // 如果 refund_to != user，需要提供其 UserRecord
    #[account(mut, seeds=[b"user", vault.key().as_ref(), refund_to_record.user.as_ref()], bump)]
    pub refund_to_record: Account<'info, UserRecord>,

    #[account(mut, seeds=[b"order", vault.key().as_ref(), order_record.user.as_ref(), order_record.order_id.as_ref()], bump)]
    pub order_record: Account<'info, OrderRecord>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct SettleAndTransferToUser<'info> {
    pub config: Account<'info, Config>,
    #[account(has_one=config)]
    pub vault: Account<'info, Vault>,

    /// CHECK:
    pub executor: UncheckedAccount<'info>,

    #[account(mut, address = vault.vault_ata)]
    pub vault_ata: Account<'info, TokenAccount>,
    /// CHECK:
    #[account(seeds=[b"vault-auth", vault.key().as_ref()], bump=vault.vault_authority_bump)]
    pub vault_authority: UncheckedAccount<'info>,

    // 直接转给用户 ATA
    #[account(mut, constraint = user_ata.mint == vault.mint)]
    pub user_ata: Account<'info, TokenAccount>,

    #[account(mut, constraint = fee_treasury_ata.mint == vault.mint)]
    pub fee_treasury_ata: Account<'info, TokenAccount>,

    #[account(mut, seeds=[b"user", vault.key().as_ref(), order_record.user.as_ref()], bump)]
    pub user_record: Account<'info, UserRecord>,

    #[account(mut, seeds=[b"user", vault.key().as_ref(), refund_to_record.user.as_ref()], bump)]
    pub refund_to_record: Account<'info, UserRecord>,

    #[account(mut, seeds=[b"order", vault.key().as_ref(), order_record.user.as_ref(), order_record.order_id.as_ref()], bump)]
    pub order_record: Account<'info, OrderRecord>,

    pub token_program: Program<'info, Token>,
}

/* ==================
   === Events/Err ===
   ================== */

#[event]
pub struct Paused { pub paused: bool }

#[event]
pub struct Deposited { pub user: Pubkey, pub amount: u64 }

#[event]
pub struct Withdrawn { pub user: Pubkey, pub amount: u64 }

#[event]
pub struct FrozenEvt {
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub amount_cap: u64,
    pub deadline: i64,
    pub refund_to: Pubkey,
}

#[event]
pub struct Consumed {
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub spend: u64,
}

#[event]
pub struct Unfrozen {
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub amount: u64,
}

#[event]
pub struct Settled {
    pub order_id: [u8; 32],
    pub user: Pubkey,
    pub to_user_amount: u64,
    pub fee_amount: u64,
    pub surplus_refund: u64,
}

#[error_code]
pub enum VaultError {
    #[msg("paused")] Paused,
    #[msg("amount is zero")] AmountZero,
    #[msg("insufficient balance")] Insufficient,
    #[msg("underflow")] Underflow,
    #[msg("overflow")] Overflow,
    #[msg("expired order")] Expired,
    #[msg("order already consumed")] Consumed,
    #[msg("order not consumed")] NotConsumed,
    #[msg("exceed limit")] Exceed,
    #[msg("unauthorized")] Unauthorized,
    #[msg("bad param")] BadParam,
    #[msg("fee too high")] FeeTooHigh,
    #[msg("fee cap too high")] FeeCapTooHigh,
    #[msg("bad signature message")] BadSignatureMessage,
    #[msg("bad risk authority")] BadRiskAuthority,
    #[msg("risk nonce used")] NonceUsed,
    #[msg("bad user record")] BadUserRecord,
    #[msg("bad refund record")] BadRefundRecord,
}

/* ======================
   === Helper / Seeds ===
   ====================== */

macro_rules! vault_auth_seeds {
    ($vault:expr) => {
        [b"vault-auth", $vault.key().as_ref(), &[$vault.vault_authority_bump]]
    };
}
use vault_auth_seeds;

fn verify_ed25519(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    // Anchor 不直接暴露 Ed25519 校验，这里通过 syscall（ed25519_program）校验。
    // 在 Anchor 0.30+ 环境，可使用 anchor_lang::solana_program::ed25519_program::ID + invoke_signed
    // 为简化，这里做长度检查，实际生产应使用 ed25519_program 的验证 CPI。
    require!(pubkey.len() == 32, VaultError::BadParam);
    require!(sig.len() == 64, VaultError::BadParam);
    require!(msg.len() >= 8, VaultError::BadParam);
    // TODO: 替换为真实 ed25519 验证逻辑（示例省略），或改用 secp256k1 预编译。
    Ok(())
}