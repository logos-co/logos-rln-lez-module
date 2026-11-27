// Checks the core_ffi.h this plugin links against the layouts rust-lib/src/wallet.rs copies by
// hand: the C++ compiler lays out the real header, so a struct or enum LEZ changes fails the
// plugin build here.
//
// The numbers are written twice, here and in wallet.rs's `layout!` block, because the Rust crate
// is built without LEZ's header (the builder compiles rust-lib/ on its own) and this file sees
// no Rust. Each check covers one side: this one the header, wallet.rs the Rust copy. Change
// both together.

#include <cstddef>
#include <cstdint>

#include "core_ffi.h"

#if UINTPTR_MAX == UINT64_MAX

#define LAYOUT(T, size, align)                                 \
    static_assert(sizeof(T) == (size), "size of " #T);         \
    static_assert(alignof(T) == (align), "align of " #T)
#define FIELD(T, f, offset) \
    static_assert(offsetof(T, f) == (offset), "offset of " #T "." #f)
#define WIDTH(T, f, width) static_assert(sizeof(T::f) == (width), "width of " #T "." #f)
#define VALUE(name, value) static_assert(name == (value), "value of " #name)

static_assert(sizeof(enum FfiOperationError) == 4, "width of enum FfiOperationError");
static_assert(sizeof(enum FfiAccountIdentityKind) == 4, "width of enum FfiAccountIdentityKind");
static_assert(sizeof(enum FfiKeyType) == 4, "width of enum FfiKeyType");
static_assert(sizeof(enum FfiFeeKind) == 4, "width of enum FfiFeeKind");

VALUE(FfiOperationError_Success, 0);
VALUE(FfiOperationError_NullPointer, 1);
VALUE(FfiOperationError_InvalidUtf8, 2);
VALUE(FfiOperationError_InvalidArgument, 3);
VALUE(FfiOperationError_SequencerInitializationError, 4);
VALUE(FfiOperationError_WalletNotInitialized, 5);
VALUE(FfiOperationError_ConfigError, 6);
VALUE(FfiOperationError_StorageError, 7);
VALUE(FfiOperationError_NetworkError, 8);
VALUE(FfiOperationError_QueryError, 9);
VALUE(FfiOperationError_AccountNotFound, 10);
VALUE(FfiOperationError_KeyNotFound, 11);
VALUE(FfiOperationError_InsufficientFunds, 12);
VALUE(FfiOperationError_InvalidAccountId, 13);
VALUE(FfiOperationError_RuntimeError, 14);
VALUE(FfiOperationError_PasswordRequired, 15);
VALUE(FfiOperationError_SyncError, 16);
VALUE(FfiOperationError_SerializationError, 17);
VALUE(FfiOperationError_InvalidTypeConversion, 18);
VALUE(FfiOperationError_InvalidKeyValue, 19);
VALUE(FfiOperationError_InvalidBytecode, 20);
VALUE(FfiOperationError_PayerCannotFund, 21);
VALUE(FfiOperationError_NotSupported, 22);
VALUE(FfiOperationError_ResponseTooBig, 23);
VALUE(FfiOperationError_MessageNotFound, 24);
VALUE(FfiOperationError_WrongPassword, 25);
VALUE(FfiOperationError_WouldRevert, 26);
VALUE(FfiOperationError_InternalError, 99);

VALUE(FfiAccountIdentityKind_Public, 0);
VALUE(FfiAccountIdentityKind_PublicNoSign, 1);
VALUE(FfiAccountIdentityKind_PublicPda, 9);
VALUE(FfiKeyType_Schnorr, 0);

LAYOUT(FfiBytes32, 32, 1);
FIELD(FfiBytes32, data, 0);

LAYOUT(FfiU128, 16, 1);
FIELD(FfiU128, data, 0);

LAYOUT(FfiActorState, 48, 8);
FIELD(FfiActorState, program, 0);
FIELD(FfiActorState, data, 32);
FIELD(FfiActorState, data_len, 40);

LAYOUT(FfiAccount, 32, 8);
FIELD(FfiAccount, actor_states, 0);
FIELD(FfiAccount, actor_states_len, 8);
FIELD(FfiAccount, nonce, 16);

LAYOUT(FfiSigningKeyState, 36, 4);
FIELD(FfiSigningKeyState, key_type, 0);
FIELD(FfiSigningKeyState, key_commitment, 4);

LAYOUT(FfiAccountIdentity, 264, 8);
FIELD(FfiAccountIdentity, kind, 0);
FIELD(FfiAccountIdentity, account_id, 4);
WIDTH(FfiAccountIdentity, account_id, 32);
FIELD(FfiAccountIdentity, key_path, 40);
FIELD(FfiAccountIdentity, initial_key, 48);
FIELD(FfiAccountIdentity, authority, 84);
FIELD(FfiAccountIdentity, seed, 116);
FIELD(FfiAccountIdentity, authorization_secret_key, 148);
FIELD(FfiAccountIdentity, nullifier_secret_key, 180);
FIELD(FfiAccountIdentity, nullifier_public_key, 212);
WIDTH(FfiAccountIdentity, nullifier_public_key, 32);
FIELD(FfiAccountIdentity, viewing_public_key, 248);
FIELD(FfiAccountIdentity, viewing_public_key_len, 256);

LAYOUT(FfiAccountMention, 320, 8);
FIELD(FfiAccountMention, identity, 0);
FIELD(FfiAccountMention, program_account_id, 264);
FIELD(FfiAccountMention, authorizes, 296);
WIDTH(FfiAccountMention, authorizes, 1);
FIELD(FfiAccountMention, address_openings, 304);
FIELD(FfiAccountMention, address_openings_size, 312);

LAYOUT(FfiFeeState, 72, 8);
FIELD(FfiFeeState, height, 0);
FIELD(FfiFeeState, base_fee_exec, 8);
FIELD(FfiFeeState, base_fee_stor, 16);
FIELD(FfiFeeState, next_base_fee_exec_floor, 24);
FIELD(FfiFeeState, next_base_fee_exec_ceiling, 32);
FIELD(FfiFeeState, next_base_fee_stor_floor, 40);
FIELD(FfiFeeState, next_base_fee_stor_ceiling, 48);
FIELD(FfiFeeState, max_gas_exec, 56);
FIELD(FfiFeeState, max_gas_stor, 64);

LAYOUT(FfiDryRunReport, 192, 8);
FIELD(FfiDryRunReport, fee_state, 0);
FIELD(FfiDryRunReport, cycles, 72);
FIELD(FfiDryRunReport, fee_at_head, 80);
FIELD(FfiDryRunReport, reserve_at_head, 96);
FIELD(FfiDryRunReport, wire_bytes, 112);
FIELD(FfiDryRunReport, revert_reason, 120);
FIELD(FfiDryRunReport, headroom_blocks, 128);
FIELD(FfiDryRunReport, exec_ceiling, 136);
FIELD(FfiDryRunReport, stor_ceiling, 144);
FIELD(FfiDryRunReport, headroom_reserve, 152);
FIELD(FfiDryRunReport, claims, 168);
FIELD(FfiDryRunReport, swept, 176);

LAYOUT(FfiFeeDeclaration, 64, 8);
FIELD(FfiFeeDeclaration, payer, 0);
FIELD(FfiFeeDeclaration, gas_limit, 32);
FIELD(FfiFeeDeclaration, tip, 40);
FIELD(FfiFeeDeclaration, max_fee, 48);

LAYOUT(FfiPrivateFee, 96, 8);
FIELD(FfiPrivateFee, payer, 0);
FIELD(FfiPrivateFee, reserve, 32);
FIELD(FfiPrivateFee, tip, 48);
FIELD(FfiPrivateFee, has_refund_to, 56);
FIELD(FfiPrivateFee, refund_to, 57);
WIDTH(FfiPrivateFee, refund_to, 32);

LAYOUT(FfiDeclaredFee, 168, 8);
FIELD(FfiDeclaredFee, kind, 0);
WIDTH(FfiDeclaredFee, kind, 4);
FIELD(FfiDeclaredFee, public_fee, 8);
FIELD(FfiDeclaredFee, private_fee, 72);

LAYOUT(FfiTransactionResult, 400, 8);
FIELD(FfiTransactionResult, tx_hash, 0);
FIELD(FfiTransactionResult, success, 8);
WIDTH(FfiTransactionResult, success, 1);
FIELD(FfiTransactionResult, secrets_data, 16);
FIELD(FfiTransactionResult, secrets_size, 24);
FIELD(FfiTransactionResult, is_dry_run, 32);
WIDTH(FfiTransactionResult, is_dry_run, 1);
FIELD(FfiTransactionResult, dry_run, 40);
FIELD(FfiTransactionResult, fee, 232);

LAYOUT(FfiCreateWalletOutput, 16, 8);
FIELD(FfiCreateWalletOutput, wallet, 0);
FIELD(FfiCreateWalletOutput, mnemonic, 8);

#endif
