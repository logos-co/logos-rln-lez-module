use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::lock;
use crate::networks;
use crate::rln_core::bytes_to_hex;

const HOME_ENV: &str = "LEE_WALLET_HOME_DIR";

const SEQUENCER_ENV: &str = "LEZ_RLN_SEQUENCER";

const NETWORK_ENV: &str = "LEZ_RLN_NETWORK";

const CONFIG_FILE: &str = "wallet_config.json";

const NETWORK_FILE: &str = "network.json";

const AWAIT_DETAIL: &str = "no network selected — no wallet_config.json, LEZ_RLN_SEQUENCER \
     unset; rln_module.start selects one from its registry ids";

const PAYER_KEY_ENV: &str = "LEZ_RLN_PAYER_KEY";

const PASSWORD_ENV: &str = "LEE_WALLET_PASSWORD";

const PAYER_FILE: &str = "payer.json";

const READY_WAIT: Duration = Duration::from_secs(30);

/// The wallet's `gas_limit` (wallet_config.json): the budget a public send is
/// simulated within and the most it may declare. A send declares the cycles it
/// measures plus the wallet's margin (25%), at most this. The pre-send balance
/// check reserves this whole budget. It must stay above the heaviest call with
/// margin: on the 0.5 guest, Slash measures 641,956 cycles (802,445 declared).
pub(crate) const GAS_LIMIT: u64 = 2_000_000;

#[allow(unsafe_code, reason = "core_ffi C-ABI declarations")]
mod ffi {
    use std::ffi::{c_char, c_void};

    pub type WalletHandle = c_void;

    // FfiOperationError values, here and in `describe`; src/core_ffi_layout.cpp checks each
    // against the header, so change both together.
    pub const SUCCESS: i32 = 0;
    pub const WALLET_NOT_INITIALIZED: i32 = 5;
    pub const STORAGE_ERROR: i32 = 7;
    pub const NETWORK_ERROR: i32 = 8;
    pub const ACCOUNT_NOT_FOUND: i32 = 10;
    pub const KEY_NOT_FOUND: i32 = 11;
    pub const INVALID_ACCOUNT_ID: i32 = 13;
    pub const PAYER_CANNOT_FUND: i32 = 21;
    pub const WRONG_PASSWORD: i32 = 25;
    pub const WOULD_REVERT: i32 = 26;
    #[cfg(test)]
    pub const NO_WALLET: i32 = WALLET_NOT_INITIALIZED;

    pub fn describe(rc: i32) -> String {
        let name = match rc {
            SUCCESS => "success",
            1 => "null pointer",
            2 => "invalid utf-8",
            3 => "invalid argument",
            4 => "sequencer initialization error",
            WALLET_NOT_INITIALIZED => "wallet not initialized",
            6 => "config error",
            STORAGE_ERROR => "storage error",
            NETWORK_ERROR => "network error",
            9 => "query error",
            ACCOUNT_NOT_FOUND => "account not found",
            KEY_NOT_FOUND => "key not found",
            12 => "insufficient funds",
            INVALID_ACCOUNT_ID => "invalid account id",
            14 => "runtime error",
            15 => "password required",
            16 => "sync error",
            17 => "serialization error",
            18 => "invalid type conversion",
            19 => "invalid key value",
            20 => "invalid bytecode",
            PAYER_CANNOT_FUND => "payer cannot fund",
            22 => "not supported",
            23 => "response too big",
            24 => "message not found",
            WRONG_PASSWORD => "wrong password",
            WOULD_REVERT => "would revert",
            99 => "internal error",
            _ => "unlisted",
        };
        format!("code {rc} ({name})")
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Bytes32 {
        pub data: [u8; 32],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct U128 {
        pub data: [u8; 16],
    }

    #[repr(C)]
    pub struct ActorState {
        pub program: Bytes32,
        pub data: *const u8,
        pub data_len: usize,
    }

    #[repr(C)]
    pub struct Account {
        pub actor_states: *const ActorState,
        pub actor_states_len: usize,
        pub nonce: U128,
    }

    impl Default for Account {
        fn default() -> Self {
            Self {
                actor_states: std::ptr::null(),
                actor_states_len: 0,
                nonce: U128::default(),
            }
        }
    }

    // FfiAccountIdentityKind and FfiKeyType values, checked against the header by
    // src/core_ffi_layout.cpp.
    pub const KIND_PUBLIC: i32 = 0;
    pub const KIND_PUBLIC_NO_SIGN: i32 = 1;
    pub const KIND_PUBLIC_PDA: i32 = 9;

    pub const KEY_TYPE_SCHNORR: i32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct SigningKeyState {
        pub key_type: i32,
        pub key_commitment: Bytes32,
    }

    #[repr(C)]
    pub struct AccountIdentity {
        pub kind: i32,
        pub account_id: Bytes32,
        pub key_path: *mut c_char,
        pub initial_key: SigningKeyState,
        pub authority: Bytes32,
        pub seed: Bytes32,
        pub authorization_secret_key: Bytes32,
        pub nullifier_secret_key: Bytes32,
        pub nullifier_public_key: Bytes32,
        pub viewing_public_key: *const u8,
        pub viewing_public_key_len: usize,
    }

    impl AccountIdentity {
        fn blank(kind: i32, account_id: [u8; 32]) -> Self {
            Self {
                kind,
                account_id: Bytes32 { data: account_id },
                key_path: std::ptr::null_mut(),
                initial_key: SigningKeyState::default(),
                authority: Bytes32::default(),
                seed: Bytes32::default(),
                authorization_secret_key: Bytes32::default(),
                nullifier_secret_key: Bytes32::default(),
                nullifier_public_key: Bytes32::default(),
                viewing_public_key: std::ptr::null(),
                viewing_public_key_len: 0,
            }
        }

        pub fn public(account_id: [u8; 32], kind: i32) -> Self {
            Self::blank(kind, account_id)
        }

        pub fn public_pda(program: [u8; 32], seed: [u8; 32], account_id: [u8; 32]) -> Self {
            let mut identity = Self::blank(KIND_PUBLIC_PDA, account_id);
            identity.authority = Bytes32 { data: program };
            identity.seed = Bytes32 { data: seed };
            identity
        }
    }

    #[repr(C)]
    pub struct AccountMention {
        pub identity: AccountIdentity,
        pub program_account_id: Bytes32,
        pub authorizes: bool,
        pub address_openings: *const Bytes32,
        pub address_openings_size: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct FeeState {
        pub height: u64,
        pub base_fee_exec: u64,
        pub base_fee_stor: u64,
        pub next_base_fee_exec_floor: u64,
        pub next_base_fee_exec_ceiling: u64,
        pub next_base_fee_stor_floor: u64,
        pub next_base_fee_stor_ceiling: u64,
        pub max_gas_exec: u64,
        pub max_gas_stor: u64,
    }

    #[repr(C)]
    pub struct DryRunReport {
        pub fee_state: FeeState,
        pub cycles: u64,
        pub fee_at_head: U128,
        pub reserve_at_head: U128,
        pub wire_bytes: u64,
        pub revert_reason: *mut c_char,
        pub headroom_blocks: u64,
        pub exec_ceiling: u64,
        pub stor_ceiling: u64,
        pub headroom_reserve: U128,
        pub claims: u64,
        pub swept: U128,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct FeeDeclaration {
        pub payer: Bytes32,
        pub gas_limit: u64,
        pub tip: u64,
        pub max_fee: U128,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct PrivateFee {
        pub payer: Bytes32,
        pub reserve: U128,
        pub tip: u64,
        pub has_refund_to: bool,
        pub refund_to: Bytes32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct DeclaredFee {
        pub kind: u32,
        pub public_fee: FeeDeclaration,
        pub private_fee: PrivateFee,
    }

    #[repr(C)]
    pub struct TransactionResult {
        pub tx_hash: *mut c_char,
        pub success: bool,
        pub secrets_data: *const Bytes32,
        pub secrets_size: usize,
        pub is_dry_run: bool,
        pub dry_run: DryRunReport,
        pub fee: DeclaredFee,
    }

    impl Default for TransactionResult {
        fn default() -> Self {
            Self {
                tx_hash: std::ptr::null_mut(),
                success: false,
                secrets_data: std::ptr::null(),
                secrets_size: 0,
                is_dry_run: false,
                dry_run: DryRunReport {
                    fee_state: FeeState::default(),
                    cycles: 0,
                    fee_at_head: U128::default(),
                    reserve_at_head: U128::default(),
                    wire_bytes: 0,
                    revert_reason: std::ptr::null_mut(),
                    headroom_blocks: 0,
                    exec_ceiling: 0,
                    stor_ceiling: 0,
                    headroom_reserve: U128::default(),
                    claims: 0,
                    swept: U128::default(),
                },
                fee: DeclaredFee::default(),
            }
        }
    }

    #[repr(C)]
    pub struct CreateWalletOutput {
        pub wallet: *mut WalletHandle,
        pub mnemonic: *mut c_char,
    }

    extern "C" {
        pub fn wallet_ffi_open(
            config_path: *const c_char,
            storage_path: *const c_char,
            sequencer: *const c_void,
            password: *const c_char,
            out_handle: *mut *mut WalletHandle,
        ) -> i32;

        pub fn wallet_ffi_create_new(
            config_path: *const c_char,
            storage_path: *const c_char,
            password: *const c_char,
            sequencer: *const c_void,
        ) -> CreateWalletOutput;

        pub fn wallet_ffi_save(handle: *mut WalletHandle) -> i32;

        pub fn wallet_ffi_import_public_account(
            handle: *mut WalletHandle,
            secret_hex: *const c_char,
        ) -> i32;

        pub fn wallet_ffi_create_account_public(
            handle: *mut WalletHandle,
            out_account_id: *mut Bytes32,
        ) -> i32;

        pub fn wallet_ffi_get_account_public(
            handle: *mut WalletHandle,
            account_id: *const Bytes32,
            out_account: *mut Account,
        ) -> i32;

        pub fn wallet_ffi_free_account_data(account: *mut Account);

        pub fn wallet_ffi_get_balance(
            handle: *mut WalletHandle,
            account_id: *const Bytes32,
            is_public: bool,
            out_balance: *mut [u8; 16],
        ) -> i32;

        pub fn wallet_ffi_get_public_account_initial_key(
            handle: *mut WalletHandle,
            account_id: *const Bytes32,
            out_initial_key: *mut SigningKeyState,
        ) -> i32;

        pub fn wallet_ffi_send_generic_public_transaction(
            handle: *mut WalletHandle,
            account_mentions: *const AccountMention,
            account_mentions_size: usize,
            root_mention: usize,
            message: *const u8,
            message_size: usize,
            payer: *const Bytes32,
            out_result: *mut TransactionResult,
        ) -> i32;

        pub fn wallet_ffi_free_transaction_result(result: *mut TransactionResult);

        pub fn wallet_ffi_sync_to_block(handle: *mut WalletHandle, block_id: u64) -> i32;

        pub fn wallet_ffi_get_current_block_height(
            handle: *mut WalletHandle,
            out_block_height: *mut u64,
        ) -> i32;

        pub fn primitives_ffi_free_cstring(block: *mut c_char);
    }

    // The layouts a C compiler gives core_ffi.h's structs on a 64-bit target, checked against
    // the copies above: an edit to a copy that leaves the C layout fails the build here. The
    // header itself is not visible to this crate's build; src/core_ffi_layout.cpp checks it
    // against the same numbers in the plugin build. Change both together. A field that padding
    // follows also states its width (`@ offset: width`): the next offset does not pin it.
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        use std::mem::offset_of;
        const fn width<T, F>(_: fn(&T) -> &F) -> usize {
            size_of::<F>()
        }
        macro_rules! layout {
            ($t:ty, $size:literal, $align:literal
             $(, $field:ident @ $offset:literal $(: $width:literal)?)*) => {
                assert!(size_of::<$t>() == $size, concat!("size of ", stringify!($t)));
                assert!(align_of::<$t>() == $align, concat!("align of ", stringify!($t)));
                $(
                    assert!(
                        offset_of!($t, $field) == $offset,
                        concat!("offset of ", stringify!($t), ".", stringify!($field))
                    );
                    $(assert!(
                        width(|v: &$t| &v.$field) == $width,
                        concat!("width of ", stringify!($t), ".", stringify!($field))
                    );)?
                )*
            };
        }
        layout!(Bytes32, 32, 1, data @ 0);
        layout!(U128, 16, 1, data @ 0);
        layout!(ActorState, 48, 8, program @ 0, data @ 32, data_len @ 40);
        layout!(Account, 32, 8, actor_states @ 0, actor_states_len @ 8, nonce @ 16);
        layout!(SigningKeyState, 36, 4, key_type @ 0, key_commitment @ 4);
        layout!(
            AccountIdentity, 264, 8,
            kind @ 0, account_id @ 4: 32, key_path @ 40, initial_key @ 48, authority @ 84,
            seed @ 116, authorization_secret_key @ 148, nullifier_secret_key @ 180,
            nullifier_public_key @ 212: 32, viewing_public_key @ 248, viewing_public_key_len @ 256
        );
        layout!(
            AccountMention, 320, 8,
            identity @ 0, program_account_id @ 264, authorizes @ 296: 1, address_openings @ 304,
            address_openings_size @ 312
        );
        layout!(
            FeeState, 72, 8,
            height @ 0, base_fee_exec @ 8, base_fee_stor @ 16, next_base_fee_exec_floor @ 24,
            next_base_fee_exec_ceiling @ 32, next_base_fee_stor_floor @ 40,
            next_base_fee_stor_ceiling @ 48, max_gas_exec @ 56, max_gas_stor @ 64
        );
        layout!(
            DryRunReport, 192, 8,
            fee_state @ 0, cycles @ 72, fee_at_head @ 80, reserve_at_head @ 96, wire_bytes @ 112,
            revert_reason @ 120, headroom_blocks @ 128, exec_ceiling @ 136, stor_ceiling @ 144,
            headroom_reserve @ 152, claims @ 168, swept @ 176
        );
        layout!(FeeDeclaration, 64, 8, payer @ 0, gas_limit @ 32, tip @ 40, max_fee @ 48);
        layout!(
            PrivateFee, 96, 8,
            payer @ 0, reserve @ 32, tip @ 48, has_refund_to @ 56, refund_to @ 57: 32
        );
        layout!(DeclaredFee, 168, 8, kind @ 0: 4, public_fee @ 8, private_fee @ 72);
        layout!(
            TransactionResult, 400, 8,
            tx_hash @ 0, success @ 8: 1, secrets_data @ 16, secrets_size @ 24,
            is_dry_run @ 32: 1, dry_run @ 40, fee @ 232
        );
        layout!(CreateWalletOutput, 16, 8, wallet @ 0, mnemonic @ 8);
    };
}

#[expect(
    unsafe_code,
    reason = "unsafe impl Send/Sync for the opaque core_ffi wallet pointer"
)]
mod handle {
    pub struct Handle(pub *mut super::ffi::WalletHandle);

    // SAFETY: the pointer is opaque — this crate never dereferences it — and
    // every library entry point takes the wallet's own lock before use.
    unsafe impl Send for Handle {}
    // SAFETY: a shared `&Handle` only passes the pointer to core_ffi entry points, each of
    // which takes the wallet's own lock, so concurrent calls are serialized by the library.
    unsafe impl Sync for Handle {}
}
use handle::Handle;

pub(crate) enum Readiness {
    Pending(String),
    Ready,
    Failed(String),
}

static STATE: Mutex<Readiness> = Mutex::new(Readiness::Pending(String::new()));

struct Wallet {
    handle: Handle,
    payer_hex: String,
    payer_public_key: String,
}

static WALLET: OnceLock<Wallet> = OnceLock::new();

static SEND_LOCK: Mutex<()> = Mutex::new(());

static SETTLED: Condvar = Condvar::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Table,
    Env,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Source::Table => "table",
            Source::Env => "env",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    Operator,
    Recorded { network: String, source: Source },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HomeBinding {
    Unresolved,
    Awaiting,
    Failed,
    Operator,
    Recorded { network: String, source: Source },
}

pub(crate) struct EnvView {
    pub(crate) sequencer: String,
    pub(crate) network: String,
}

impl EnvView {
    fn from_env() -> Self {
        let read = |name: &str| std::env::var(name).unwrap_or_default().trim().to_owned();
        let sequencer = read(SEQUENCER_ENV);
        let mut network = read(NETWORK_ENV);
        network.make_ascii_lowercase();
        Self { sequencer, network }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    Adopt(Binding),
    Provision { sequencer: String, binding: Binding },
    AwaitSelection,
    Failed(String),
}

pub(crate) fn plan_home(home: &Path, env: EnvView) -> Plan {
    if home.join(CONFIG_FILE).exists() {
        return match read_marker(home) {
            Ok(binding) => Plan::Adopt(binding.unwrap_or(Binding::Operator)),
            Err(e) => Plan::Failed(e),
        };
    }
    if !env.sequencer.is_empty() {
        let binding = if env.network.is_empty() {
            Binding::Operator
        } else {
            Binding::Recorded {
                network: env.network,
                source: Source::Env,
            }
        };
        return Plan::Provision {
            sequencer: env.sequencer,
            binding,
        };
    }
    if !env.network.is_empty() {
        return match networks::network(&env.network) {
            Some(n) => Plan::Provision {
                sequencer: n.sequencer.clone(),
                binding: Binding::Recorded {
                    network: n.reference.clone(),
                    source: Source::Table,
                },
            },
            None => Plan::Failed(format!(
                "{NETWORK_ENV}: {}",
                unknown_network(&env.network, &networks::known_references())
            )),
        };
    }
    Plan::AwaitSelection
}

fn unknown_network(reference: &str, known: &[&str]) -> String {
    let known = if known.is_empty() {
        "none".to_owned()
    } else {
        known.join(", ")
    };
    format!("unknown network '{reference}' (known: {known}); set {SEQUENCER_ENV} or {HOME_ENV}")
}

fn read_marker(home: &Path) -> Result<Option<Binding>, String> {
    let path = home.join(NETWORK_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut doc: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("{} is not JSON: {e}", path.display()))?;
    let network = match doc.get_mut("network").map(serde_json::Value::take) {
        Some(serde_json::Value::String(network)) => network,
        _ => String::new(),
    };
    let source = match doc.get("source").and_then(|v| v.as_str()) {
        Some("table") => Source::Table,
        Some("env") => Source::Env,
        other => return Err(format!("{}: unknown source {other:?}", path.display())),
    };
    if network.is_empty() {
        return Err(format!("{} names no network", path.display()));
    }
    Ok(Some(Binding::Recorded { network, source }))
}

fn provision_home(home: &Path, sequencer: &str, binding: &Binding) -> Result<(), String> {
    std::fs::create_dir_all(home).map_err(|e| format!("create {}: {e}", home.display()))?;
    let marker = home.join(NETWORK_FILE);
    match binding {
        Binding::Recorded { network, source } => {
            let doc = serde_json::json!({ "network": network, "source": source.as_str() });
            write_atomic(&marker, &doc.to_string())?;
        }
        Binding::Operator => match std::fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove {}: {e}", marker.display())),
        },
    }
    write_atomic(&home.join(CONFIG_FILE), &wallet_config_json(sequencer))
}

fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, contents).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
}

enum Selection {
    Unresolved,
    Awaiting(PathBuf),
    Bound { home: PathBuf, binding: Binding },
    Failed(String),
}

struct Selector {
    selection: Selection,
    operator_noted: bool,
}

static SELECTION: Mutex<Selector> = Mutex::new(Selector {
    selection: Selection::Unresolved,
    operator_noted: false,
});

#[derive(Debug, PartialEq, Eq)]
enum Action {
    None,
    Start(PathBuf),
    Await,
    Fail(String),
}

fn perform(action: Action) {
    match action {
        Action::None => {}
        Action::Start(home) => start_bring_up(home),
        Action::Await => pending(AWAIT_DETAIL),
        Action::Fail(reason) => fail(reason),
    }
}

fn normalize_sequencer_url(url: &str) -> &str {
    url.trim().trim_end_matches('/')
}

fn update_config_sequencer(raw: &str, sequencer: &str) -> Result<String, String> {
    let mut doc: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?;
    let Some(obj) = doc.as_object_mut() else {
        return Err("expected a JSON object".to_owned());
    };
    let seq = serde_json::Value::String(sequencer.to_owned());
    obj.insert("sequencer_addr".to_owned(), seq.clone());
    match obj.get_mut("sequencer").and_then(|v| v.as_object_mut()) {
        Some(inner) => {
            inner.insert("sequencer_addr".to_owned(), seq.clone());
        }
        None => {
            obj.insert(
                "sequencer".to_owned(),
                serde_json::json!({ "sequencer_addr": sequencer }),
            );
        }
    }
    match obj
        .get_mut("sequencers")
        .and_then(|v| v.as_array_mut())
        .and_then(|arr| arr.first_mut())
        .and_then(|first| first.as_object_mut())
    {
        Some(first) => {
            first.insert("sequencer_addr".to_owned(), seq);
        }
        None => {
            obj.insert(
                "sequencers".to_owned(),
                serde_json::json!([{ "sequencer_addr": sequencer }]),
            );
        }
    }
    Ok(doc.to_string())
}

fn reconcile_table_sequencer(home: &Path, binding: &Binding) -> Result<(), String> {
    let Binding::Recorded {
        network,
        source: Source::Table,
    } = binding
    else {
        return Ok(());
    };
    let Some(entry) = networks::network(network) else {
        return Err(format!(
            "wallet home {} is bound to table network '{network}', which is no longer in the \
             network table ({})",
            home.display(),
            unknown_network(network, &networks::known_references()),
        ));
    };
    let config_path = home.join(CONFIG_FILE);
    let raw = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("read {}: {e}", config_path.display()))?;
    let saved = sequencer_of_config(&raw);
    if saved.as_deref().map(normalize_sequencer_url)
        == Some(normalize_sequencer_url(&entry.sequencer))
    {
        return Ok(());
    }
    let updated = update_config_sequencer(&raw, &entry.sequencer).map_err(|e| {
        format!(
            "update {} for table network '{network}': {e}",
            config_path.display()
        )
    })?;
    write_atomic(&config_path, &updated)?;
    eprintln!(
        "lez-rln wallet: updated {} sequencer for table network '{network}' from {} to {}",
        home.display(),
        saved.as_deref().unwrap_or("<missing>"),
        entry.sequencer,
    );
    Ok(())
}

fn apply_plan(sel: &mut Selector, home: PathBuf, plan: Plan) -> Action {
    match plan {
        Plan::Adopt(binding) => {
            if let Err(e) = reconcile_table_sequencer(&home, &binding) {
                sel.selection = Selection::Failed(e.clone());
                return Action::Fail(e);
            }
            log_binding("adopting", &home, &binding);
            sel.selection = Selection::Bound {
                home: home.clone(),
                binding,
            };
            Action::Start(home)
        }
        Plan::Provision { sequencer, binding } => {
            if let Err(e) = provision_home(&home, &sequencer, &binding) {
                sel.selection = Selection::Failed(e.clone());
                return Action::Fail(e);
            }
            log_binding(&format!("provisioned for {sequencer}"), &home, &binding);
            sel.selection = Selection::Bound {
                home: home.clone(),
                binding,
            };
            Action::Start(home)
        }
        Plan::AwaitSelection => {
            eprintln!("lez-rln wallet: {} — {AWAIT_DETAIL}", home.display());
            sel.selection = Selection::Awaiting(home);
            Action::Await
        }
        Plan::Failed(reason) => {
            sel.selection = Selection::Failed(reason.clone());
            Action::Fail(reason)
        }
    }
}

fn log_binding(what: &str, home: &Path, binding: &Binding) {
    match binding {
        Binding::Operator => eprintln!(
            "lez-rln wallet: {what} {} (operator-configured)",
            home.display()
        ),
        Binding::Recorded { network, source } => eprintln!(
            "lez-rln wallet: {what} {} (network {network}, from {})",
            home.display(),
            source.as_str()
        ),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct NetworkReply {
    accepted: bool,
    detail: String,
    network: String,
    retry: bool,
    source: &'static str,
}

impl NetworkReply {
    fn refused(detail: String, network: &str) -> Self {
        Self {
            accepted: false,
            detail,
            network: network.to_owned(),
            retry: false,
            source: "",
        }
    }

    fn to_json(&self) -> String {
        serde_json::json!({
            "accepted": self.accepted,
            "detail": self.detail,
            "network": self.network,
            "retry": self.retry,
            "source": self.source,
        })
        .to_string()
    }
}

fn select_network(sel: &mut Selector, reference: &str) -> (NetworkReply, Action) {
    let reference = reference.trim().to_ascii_lowercase();
    let home = match &sel.selection {
        Selection::Unresolved => {
            return (
                NetworkReply {
                    accepted: false,
                    detail: "the wallet home is not resolved yet".to_owned(),
                    network: String::new(),
                    retry: true,
                    source: "",
                },
                Action::None,
            );
        }
        Selection::Failed(reason) => {
            return (
                NetworkReply::refused(format!("the wallet cannot come up: {reason}"), ""),
                Action::None,
            )
        }
        Selection::Bound { home, binding } => {
            return (
                answer_bound(home, binding, reference, &mut sel.operator_noted),
                Action::None,
            )
        }
        Selection::Awaiting(home) => home.clone(),
    };

    if home.join(CONFIG_FILE).exists() {
        let plan = plan_home(
            &home,
            EnvView {
                sequencer: String::new(),
                network: String::new(),
            },
        );
        let action = apply_plan(sel, home, plan);
        let reply = match &sel.selection {
            Selection::Bound { home, binding } => {
                answer_bound(home, binding, reference, &mut sel.operator_noted)
            }
            Selection::Failed(reason) => {
                NetworkReply::refused(format!("the wallet cannot come up: {reason}"), "")
            }
            _ => NetworkReply::refused("the wallet home changed under selection".to_owned(), ""),
        };
        return (reply, action);
    }

    let Some(network) = networks::network(&reference) else {
        return (
            NetworkReply::refused(
                unknown_network(&reference, &networks::known_references()),
                "",
            ),
            Action::None,
        );
    };
    let binding = Binding::Recorded {
        network: network.reference.clone(),
        source: Source::Table,
    };
    let action = apply_plan(
        sel,
        home,
        Plan::Provision {
            sequencer: network.sequencer.clone(),
            binding,
        },
    );
    let reply = match &action {
        Action::Fail(e) => NetworkReply::refused(e.clone(), ""),
        _ => NetworkReply {
            accepted: true,
            detail: String::new(),
            network: reference,
            retry: false,
            source: Source::Table.as_str(),
        },
    };
    (reply, action)
}

fn answer_bound(
    home: &Path,
    binding: &Binding,
    reference: String,
    operator_noted: &mut bool,
) -> NetworkReply {
    match binding {
        Binding::Operator => {
            if !*operator_noted {
                *operator_noted = true;
                eprintln!(
                    "lez-rln wallet: {} was configured by its operator — network '{reference}' \
                     is not checked against it",
                    home.display()
                );
            }
            NetworkReply {
                accepted: true,
                detail: "operator-configured home; the network is not checked".to_owned(),
                network: reference,
                retry: false,
                source: "operator",
            }
        }
        Binding::Recorded { network, source } if *network == reference => NetworkReply {
            accepted: true,
            detail: String::new(),
            network: reference,
            retry: false,
            source: source.as_str(),
        },
        Binding::Recorded { network, .. } => NetworkReply::refused(
            format!(
                "wallet home {} is bound to network {network}; refusing to re-point it to \
                 {reference}",
                home.display()
            ),
            network,
        ),
    }
}

pub(crate) fn use_network(reference: &str) -> String {
    let mut sel = lock(&SELECTION);
    let (reply, action) = select_network(&mut sel, reference);
    if !reply.retry {
        eprintln!(
            "lez-rln wallet: use_network({reference}) -> accepted={} {}",
            reply.accepted, reply.detail
        );
    }
    perform(action);
    reply.to_json()
}

pub(crate) fn bound_network() -> Option<String> {
    match &lock(&SELECTION).selection {
        Selection::Bound {
            binding: Binding::Recorded { network, .. },
            ..
        } => Some(network.clone()),
        _ => None,
    }
}

pub(crate) fn home_binding() -> HomeBinding {
    match &lock(&SELECTION).selection {
        Selection::Unresolved => HomeBinding::Unresolved,
        Selection::Awaiting(_) => HomeBinding::Awaiting,
        Selection::Failed(_) => HomeBinding::Failed,
        Selection::Bound {
            binding: Binding::Operator,
            ..
        } => HomeBinding::Operator,
        Selection::Bound {
            binding: Binding::Recorded { network, source },
            ..
        } => HomeBinding::Recorded {
            network: network.clone(),
            source: *source,
        },
    }
}

pub(crate) fn sequencer_addr() -> Option<String> {
    let path = match &lock(&SELECTION).selection {
        Selection::Bound { home, .. } => home.join(CONFIG_FILE),
        _ => return None,
    };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| eprintln!("lez-rln wallet: read {}: {e}", path.display()))
        .ok()?;
    sequencer_of_config(&raw)
}

fn sequencer_of_config(raw: &str) -> Option<String> {
    let config: serde_json::Value = serde_json::from_str(raw).ok()?;
    config
        .pointer("/sequencer/sequencer_addr")
        .or_else(|| config.pointer("/sequencers/0/sequencer_addr"))
        .or_else(|| config.get("sequencer_addr"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn spawn_bring_up(persistence_path: &str) {
    let mut sel = lock(&SELECTION);
    if !matches!(sel.selection, Selection::Unresolved) {
        eprintln!("lez-rln wallet: bring-up already resolved, ignoring the repeat");
        return;
    }
    let home = match std::env::var(HOME_ENV) {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir.trim()),
        _ => {
            if persistence_path.is_empty() {
                let reason = format!(
                    "no instance_persistence_path from the host and no {HOME_ENV} — the wallet \
                     has nowhere to live"
                );
                sel.selection = Selection::Failed(reason.clone());
                fail(reason);
                return;
            }
            PathBuf::from(persistence_path).join("wallet-home")
        }
    };
    let plan = plan_home(&home, EnvView::from_env());
    let action = apply_plan(&mut sel, home, plan);
    perform(action);
}

fn start_bring_up(home: PathBuf) {
    if BRINGUP_STARTED.swap(true, Ordering::SeqCst) {
        eprintln!("lez-rln wallet: bring-up already running, ignoring the repeat");
        return;
    }
    std::thread::Builder::new()
        .name("lez-rln-wallet".to_owned())
        .spawn(move || bring_up(&home))
        .map(|_| ())
        .unwrap_or_else(|e| {
            BRINGUP_STARTED.store(false, Ordering::SeqCst);
            fail(format!("cannot spawn the wallet bring-up thread: {e}"));
        });
}

static BRINGUP_STARTED: AtomicBool = AtomicBool::new(false);

fn fail(reason: String) {
    eprintln!("lez-rln wallet: {reason}");
    let mut state = lock(&STATE);
    *state = Readiness::Failed(reason);
    SETTLED.notify_all();
}

fn pending(detail: impl Into<String>) {
    let mut state = lock(&STATE);
    *state = Readiness::Pending(detail.into());
}

fn bring_up(home: &Path) {
    if let Err(e) = std::fs::create_dir_all(home) {
        fail(format!("create {}: {e}", home.display()));
        return;
    }
    let config_path = home.join(CONFIG_FILE);
    let storage_path = home.join("storage.json");

    let handle = match open_with_retry(&config_path, &storage_path) {
        Ok(h) => h,
        Err(e) => {
            fail(e);
            return;
        }
    };

    if let Err(e) = import_payer_key(&handle) {
        fail(e);
        return;
    }

    let payer_hex = match resolve_payer(&handle, home) {
        Ok(p) => p,
        Err(e) => {
            fail(e);
            return;
        }
    };
    let payer_public_key = match initial_key_of(&handle, &payer_hex) {
        Ok(key) => key,
        Err(e) => {
            fail(e);
            return;
        }
    };

    match sync(&handle) {
        Ok(head) => eprintln!("lez-rln wallet: synced to block {head}"),
        Err(e) => eprintln!("lez-rln wallet: initial sync incomplete: {e}"),
    }

    let mut state = lock(&STATE);
    let _ = WALLET.set(Wallet {
        handle,
        payer_hex,
        payer_public_key,
    });
    *state = Readiness::Ready;
    SETTLED.notify_all();
    drop(state);
    eprintln!("lez-rln wallet: ready ({})", home.display());
}

fn open_with_retry(config: &Path, storage: &Path) -> Result<Handle, String> {
    const LATCH_AFTER: Duration = Duration::from_secs(600);

    let start = Instant::now();
    let mut attempt = 0_u64;
    loop {
        attempt += 1;
        match open_or_create(config, storage) {
            Ok(h) => {
                if attempt > 1 {
                    eprintln!(
                        "lez-rln wallet: opened on attempt {attempt} after {}s",
                        start.elapsed().as_secs()
                    );
                }
                return Ok(h);
            }
            Err(OpenError::Fatal(e)) => return Err(e),
            Err(OpenError::Retry(e)) => {
                let waited = start.elapsed();
                let detail = if waited >= LATCH_AFTER {
                    format!(
                        "cannot open the wallet after {}s and {attempt} attempts — is the \
                         sequencer reachable? last error: {e}",
                        waited.as_secs()
                    )
                } else {
                    format!("opening the wallet: {e}")
                };
                if attempt == 1 || waited >= LATCH_AFTER {
                    eprintln!("lez-rln wallet: {detail}");
                }
                pending(detail);
                sleep_in_slices(open_retry_interval(waited));
            }
        }
    }
}

fn open_retry_interval(waited: Duration) -> Duration {
    if waited < Duration::from_secs(60) {
        Duration::from_secs(5)
    } else if waited < Duration::from_secs(600) {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(300)
    }
}

fn sleep_in_slices(total: Duration) {
    const SLICE: Duration = Duration::from_secs(5);
    let mut left = total;
    while left > Duration::ZERO {
        let step = if left < SLICE { left } else { SLICE };
        std::thread::sleep(step);
        left -= step;
    }
}

enum OpenError {
    Retry(String),
    Fatal(String),
}

#[expect(unsafe_code, reason = "core_ffi open/create_new; frees the mnemonic")]
fn open_or_create(config: &Path, storage: &Path) -> Result<Handle, OpenError> {
    let c = cstring(config).map_err(OpenError::Fatal)?;
    let s = cstring(storage).map_err(OpenError::Fatal)?;
    let pw = CString::new(std::env::var(PASSWORD_ENV).unwrap_or_default())
        .map_err(|e| OpenError::Fatal(format!("{PASSWORD_ENV}: {e}")))?;

    if storage.exists() {
        let mut raw: *mut ffi::WalletHandle = std::ptr::null_mut();
        // SAFETY: three valid null-terminated strings alive across the call, a
        // null sequencer (the config names it), and an out-pointer we own.
        let rc = unsafe {
            ffi::wallet_ffi_open(
                c.as_ptr(),
                s.as_ptr(),
                std::ptr::null(),
                pw.as_ptr(),
                &raw mut raw,
            )
        };
        if rc != ffi::SUCCESS || raw.is_null() {
            return Err(open_error(rc, storage));
        }
        return Ok(Handle(raw));
    }

    eprintln!(
        "lez-rln wallet: no storage at {} — creating an empty wallet",
        storage.display()
    );
    // SAFETY: three valid null-terminated strings alive across the call and a
    // null sequencer.
    let out = unsafe {
        ffi::wallet_ffi_create_new(c.as_ptr(), s.as_ptr(), pw.as_ptr(), std::ptr::null())
    };
    if out.wallet.is_null() {
        return Err(OpenError::Retry(format!(
            "create_new at {} returned no handle",
            storage.display()
        )));
    }
    if !out.mnemonic.is_null() {
        // SAFETY: a string the library handed over, freed exactly once.
        unsafe { ffi::primitives_ffi_free_cstring(out.mnemonic) };
    }
    let handle = Handle(out.wallet);
    save(&handle).map_err(OpenError::Fatal)?;
    Ok(handle)
}

// Opening reads local files only, and core_ffi answers a storage error for any storage it
// cannot load, which waiting does not change: a storage another LEZ release wrote is one.
fn open_error(rc: i32, storage: &Path) -> OpenError {
    match rc {
        ffi::WRONG_PASSWORD => OpenError::Fatal(format!(
            "{PASSWORD_ENV} does not open {} — set it to the password the storage was \
             written with (empty for a plaintext storage)",
            storage.display()
        )),
        ffi::STORAGE_ERROR => OpenError::Fatal(format!(
            "this LEZ wallet cannot load {} ({}; core_ffi's \"Failed to open wallet\" line says \
             why) — a wallet home written by another LEZ release does not load in this one; \
             set {HOME_ENV} to a home made for this release, or move this one aside, then \
             restart the module: a failed bring-up is not retried",
            storage.display(),
            ffi::describe(rc)
        )),
        _ => OpenError::Retry(format!("open {}: {}", storage.display(), ffi::describe(rc))),
    }
}

#[expect(
    unsafe_code,
    reason = "core_ffi wallet_ffi_get_public_account_initial_key"
)]
fn initial_key_of(handle: &Handle, payer_hex: &str) -> Result<String, String> {
    let bytes = crate::hex::hex_to_bytes32(payer_hex)
        .ok_or_else(|| format!("the payer {payer_hex} is not 32-byte hex"))?;
    let id = ffi::Bytes32 { data: bytes };
    let mut out = ffi::SigningKeyState::default();
    // SAFETY: a live handle, an id we own alive across the call, and an out struct we own. The
    // library writes a whole `FfiSigningKeyState` into `out`, which is sound because
    // `SigningKeyState` has that C struct's layout: the `layout!` block in `ffi` checks the copy
    // and src/core_ffi_layout.cpp checks the header, against the same numbers.
    let rc = unsafe {
        ffi::wallet_ffi_get_public_account_initial_key(handle.0, &raw const id, &raw mut out)
    };
    if rc != ffi::SUCCESS {
        return Err(format!(
            "the payer {payer_hex} has no signing key in this wallet ({}) — it cannot sign a \
             registration; import its secret with {PAYER_KEY_ENV} or adopt the home that holds it",
            ffi::describe(rc)
        ));
    }
    key_state_text(&out).ok_or_else(|| {
        format!(
            "the payer {payer_hex}'s initial key has the unknown key type {}",
            out.key_type
        )
    })
}

// LEZ writes a key state (genesis `identified.key`, `wallet account show`) as the hex of its
// borsh encoding: the key type's byte, then the commitment. Schnorr is 0 in the C enum and in
// that encoding alike.
fn key_state_text(key: &ffi::SigningKeyState) -> Option<String> {
    (key.key_type == ffi::KEY_TYPE_SCHNORR)
        .then(|| format!("00{}", bytes_to_hex(&key.key_commitment.data)))
}

#[expect(unsafe_code, reason = "core_ffi wallet_ffi_import_public_account")]
fn import_payer_key(handle: &Handle) -> Result<(), String> {
    let Ok(raw) = std::env::var(PAYER_KEY_ENV) else {
        return Ok(());
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(());
    }
    if crate::hex::hex_to_bytes32(raw).is_none() {
        return Err(format!("{PAYER_KEY_ENV} is not 32-byte hex"));
    }
    let key = CString::new(raw).map_err(|e| e.to_string())?;
    // SAFETY: a live handle and a valid null-terminated hex string.
    let rc = unsafe { ffi::wallet_ffi_import_public_account(handle.0, key.as_ptr()) };
    if rc != ffi::SUCCESS {
        return Err(format!(
            "{PAYER_KEY_ENV} import failed ({})",
            ffi::describe(rc)
        ));
    }
    save(handle)?;
    eprintln!("lez-rln wallet: imported the fee payer's secret");
    Ok(())
}

fn fee_payer_env_hex() -> Result<Option<String>, String> {
    let Ok(raw) = std::env::var("LEZ_RLN_PAYER") else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    crate::hex::canonical_account_hex(raw)
        .map(Some)
        .ok_or_else(|| {
            format!("LEZ_RLN_PAYER is neither 32-byte hex nor a base58 account id: {raw}")
        })
}

#[expect(unsafe_code, reason = "core_ffi wallet_ffi_create_account_public")]
fn resolve_payer(handle: &Handle, home: &Path) -> Result<String, String> {
    if let Some(configured) = fee_payer_env_hex()? {
        eprintln!("lez-rln wallet: paying from the configured account {configured}");
        return Ok(configured);
    }

    let recorded = home.join(PAYER_FILE);
    match std::fs::read_to_string(&recorded) {
        Ok(raw) => {
            let id = raw.trim().trim_matches('"').to_ascii_lowercase();
            if crate::hex::hex_to_bytes32(&id).is_some() {
                eprintln!("lez-rln wallet: paying from {id} (recorded)");
                return Ok(id);
            }
            return Err(format!(
                "{} does not contain a 32-byte hex account id",
                recorded.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read {}: {e}", recorded.display())),
    }

    let mut out = ffi::Bytes32::default();
    // SAFETY: a live handle and an out struct we own.
    let rc = unsafe { ffi::wallet_ffi_create_account_public(handle.0, &raw mut out) };
    if rc != ffi::SUCCESS {
        return Err(format!(
            "deriving a payer account failed ({})",
            ffi::describe(rc)
        ));
    }
    save(handle)?;
    let id = bytes_to_hex(&out.data);
    std::fs::write(&recorded, &id).map_err(|e| format!("write {}: {e}", recorded.display()))?;
    eprintln!(
        "lez-rln wallet: derived the payer {id} — it holds nothing until something transfers to it"
    );
    Ok(id)
}

#[expect(unsafe_code, reason = "core_ffi wallet_ffi_save")]
fn save(handle: &Handle) -> Result<(), String> {
    // SAFETY: a live handle.
    let rc = unsafe { ffi::wallet_ffi_save(handle.0) };
    if rc != ffi::SUCCESS {
        return Err(format!("saving the wallet failed ({})", ffi::describe(rc)));
    }
    Ok(())
}

#[expect(unsafe_code, reason = "core_ffi block height and sync")]
fn sync(handle: &Handle) -> Result<u64, String> {
    let mut head: u64 = 0;
    // SAFETY: a live handle and a valid out-pointer.
    let rc = unsafe { ffi::wallet_ffi_get_current_block_height(handle.0, &raw mut head) };
    if rc != ffi::SUCCESS {
        return Err(format!("chain head unavailable ({})", ffi::describe(rc)));
    }
    // SAFETY: a live handle.
    let rc = unsafe { ffi::wallet_ffi_sync_to_block(handle.0, head) };
    if rc != ffi::SUCCESS {
        return Err(format!("sync to {head} failed ({})", ffi::describe(rc)));
    }
    Ok(head)
}

fn cstring(path: &Path) -> Result<CString, String> {
    CString::new(path.to_string_lossy().as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

fn wallet_config_json(sequencer: &str) -> String {
    serde_json::json!({
        "sequencer": { "sequencer_addr": sequencer },
        "sequencer_addr": sequencer,
        "sequencers": [{ "sequencer_addr": sequencer }],
        "seq_poll_timeout": "30s",
        "seq_tx_poll_max_blocks": 15,
        "seq_poll_max_retries": 10,
        "seq_block_poll_max_amount": 100,
        "gas_limit": GAS_LIMIT,
        "multi_sequencer_client_config": { "distribution_limit": 1, "calibration_limit": 3 },
    })
    .to_string()
}

fn wallet(who: &str) -> Option<&'static Handle> {
    let mut state = lock(&STATE);
    loop {
        match &*state {
            Readiness::Ready => break,
            Readiness::Failed(reason) => {
                eprintln!("{who}: wallet unavailable: {reason}");
                return None;
            }
            Readiness::Pending(_) => {
                let (guard, timeout) = SETTLED
                    .wait_timeout(state, READY_WAIT)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = guard;
                if timeout.timed_out() {
                    eprintln!("{who}: wallet still coming up after {READY_WAIT:?}");
                    return None;
                }
            }
        }
    }
    WALLET.get().map(|published| &published.handle)
}

pub(crate) enum AccountRead {
    Present(Vec<([u8; 32], Vec<u8>)>),
    Absent,
    Error,
}

#[expect(
    unsafe_code,
    reason = "core_ffi account read; views and frees the library-owned buffers"
)]
pub(crate) fn read_account(account_id: &[u8; 32]) -> AccountRead {
    let Some(wallet) = wallet("read_account") else {
        return AccountRead::Error;
    };
    let id = ffi::Bytes32 { data: *account_id };
    let mut account = ffi::Account::default();
    // SAFETY: a live handle, a stack id alive across the call, and an out
    // struct we own.
    let rc =
        unsafe { ffi::wallet_ffi_get_account_public(wallet.0, &raw const id, &raw mut account) };
    if rc == ffi::ACCOUNT_NOT_FOUND {
        return AccountRead::Absent;
    }
    if rc != ffi::SUCCESS {
        eprintln!(
            "read_account({}): {}",
            bytes_to_hex(account_id),
            ffi::describe(rc)
        );
        return AccountRead::Error;
    }
    let states: &[ffi::ActorState] =
        if account.actor_states.is_null() || account.actor_states_len == 0 {
            &[]
        } else {
            // SAFETY: non-null and non-empty (checked above); on success the library owns this
            // array of `actor_states_len` entries until `wallet_ffi_free_account_data` below, and
            // `states` is not used after it.
            unsafe { std::slice::from_raw_parts(account.actor_states, account.actor_states_len) }
        };
    let mut out = Vec::with_capacity(states.len());
    for state in states {
        let data: &[u8] = if state.data.is_null() || state.data_len == 0 {
            &[]
        } else {
            // SAFETY: non-null and non-empty (checked above); `data_len` bytes the library owns
            // until the free below, copied out before it.
            unsafe { std::slice::from_raw_parts(state.data, state.data_len) }
        };
        out.push((state.program.data, data.to_vec()));
    }
    // SAFETY: the struct the call just filled, freed exactly once.
    unsafe { ffi::wallet_ffi_free_account_data(&raw mut account) };
    AccountRead::Present(out)
}

pub(crate) enum MentionKind {
    Signer,
    NoSign,
    Pda { program: [u8; 32], seed: [u8; 32] },
}

pub(crate) struct Mention {
    pub(crate) account: [u8; 32],
    pub(crate) program: [u8; 32],
    pub(crate) kind: MentionKind,
}

impl Mention {
    fn to_ffi(&self) -> ffi::AccountMention {
        let identity = match &self.kind {
            MentionKind::Signer => ffi::AccountIdentity::public(self.account, ffi::KIND_PUBLIC),
            MentionKind::NoSign => {
                ffi::AccountIdentity::public(self.account, ffi::KIND_PUBLIC_NO_SIGN)
            }
            MentionKind::Pda { program, seed } => {
                ffi::AccountIdentity::public_pda(*program, *seed, self.account)
            }
        };
        ffi::AccountMention {
            identity,
            program_account_id: ffi::Bytes32 { data: self.program },
            authorizes: matches!(self.kind, MentionKind::Signer),
            address_openings: std::ptr::null(),
            address_openings_size: 0,
        }
    }
}

fn send_error(rc: i32) -> String {
    match rc {
        ffi::PAYER_CANNOT_FUND => {
            "insufficient_balance: the payer cannot cover the fee reserve (\"Incorrect fee\")"
                .to_owned()
        }
        ffi::KEY_NOT_FOUND => {
            "no_signing_key: the wallet holds no key for a signing account".to_owned()
        }
        ffi::INVALID_ACCOUNT_ID => {
            "pda_mismatch: a PDA mention's account id is not derived from its program and seed"
                .to_owned()
        }
        ffi::NETWORK_ERROR => "sequencer: the transaction was not accepted".to_owned(),
        ffi::WOULD_REVERT => {
            "would_revert: the transaction reverts when simulated, so it was not sent".to_owned()
        }
        other => format!("wallet: {}", ffi::describe(other)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SendResult {
    error: String,
    success: bool,
    tx_hash: String,
}

impl SendResult {
    pub(crate) fn accepted(self) -> Result<Self, String> {
        if self.success && !self.tx_hash.is_empty() {
            return Ok(self);
        }
        if !self.error.is_empty() {
            return Err(self.error);
        }
        Err(if self.success {
            "no tx_hash in the send reply"
        } else {
            "send failed"
        }
        .to_string())
    }

    pub(crate) fn into_tx_hash(self) -> String {
        self.tx_hash
    }

    pub(crate) fn to_json(&self) -> String {
        serde_json::to_value(self)
            .map(|v| v.to_string())
            .unwrap_or_default()
    }
}

#[expect(
    unsafe_code,
    reason = "core_ffi send; reads and frees the library-owned result"
)]
pub(crate) fn send_generic_public_transaction(
    mentions: &[Mention],
    root: usize,
    message: &[u8],
    payer_account_id_hex: &str,
) -> Option<SendResult> {
    if root >= mentions.len() {
        eprintln!(
            "send_generic_public_transaction: root mention {root} is past the {} mentions",
            mentions.len()
        );
        return None;
    }
    let ffi_mentions: Vec<ffi::AccountMention> = mentions.iter().map(Mention::to_ffi).collect();

    let payer = if payer_account_id_hex.trim().is_empty() {
        None
    } else {
        match crate::hex::hex_to_bytes32(payer_account_id_hex) {
            Some(bytes) => Some(ffi::Bytes32 { data: bytes }),
            None => {
                eprintln!(
                    "send_generic_public_transaction: payer {payer_account_id_hex} is not \
                     32-byte hex"
                );
                return None;
            }
        }
    };
    let payer_ptr = payer.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);

    let wallet = wallet("send_generic_public_transaction")?;
    let mut result = ffi::TransactionResult::default();
    let rc = {
        let _serialized = lock(&SEND_LOCK);
        // SAFETY: a live handle; mentions, message and payer all outlive the call;
        // the out struct is ours.
        unsafe {
            ffi::wallet_ffi_send_generic_public_transaction(
                wallet.0,
                ffi_mentions.as_ptr(),
                ffi_mentions.len(),
                root,
                message.as_ptr(),
                message.len(),
                payer_ptr,
                &raw mut result,
            )
        }
    };
    if rc != ffi::SUCCESS {
        let error = send_error(rc);
        eprintln!("send_generic_public_transaction failed: {error}");
        // SAFETY: freeing the out struct is the library's contract whether or
        // not the call filled it.
        unsafe { ffi::wallet_ffi_free_transaction_result(&raw mut result) };
        return Some(SendResult {
            error,
            success: false,
            tx_hash: String::new(),
        });
    }
    let tx_hash = if result.tx_hash.is_null() {
        String::new()
    } else {
        // SAFETY: non-null (checked above); a null-terminated string the library owns until the
        // free below.
        unsafe { std::ffi::CStr::from_ptr(result.tx_hash) }
            .to_string_lossy()
            .into_owned()
    };
    let success = result.success;
    // SAFETY: the struct the call just filled, freed exactly once.
    unsafe { ffi::wallet_ffi_free_transaction_result(&raw mut result) };

    Some(SendResult {
        error: String::new(),
        success,
        tx_hash,
    })
}

pub(crate) fn payer_hex() -> &'static str {
    WALLET
        .get()
        .map_or("", |published| published.payer_hex.as_str())
}

#[expect(unsafe_code, reason = "core_ffi wallet_ffi_get_balance")]
pub(crate) fn native_balance(account_hex: &str) -> Option<(String, u128)> {
    let id_hex = if account_hex.trim().is_empty() {
        payer_hex().to_owned()
    } else {
        crate::hex::canonical_account_hex(account_hex)?
    };
    if id_hex.is_empty() {
        eprintln!("native_balance: no account given and no payer resolved yet");
        return None;
    }
    let bytes = crate::hex::hex_to_bytes32(&id_hex)?;
    let wallet = wallet("native_balance")?;
    let id = ffi::Bytes32 { data: bytes };
    let mut out = [0u8; 16];
    // SAFETY: a live handle, an id we own, and a 16-byte out buffer. is_public
    // is true because a balance a program can charge is a public one.
    let rc = unsafe { ffi::wallet_ffi_get_balance(wallet.0, &raw const id, true, &raw mut out) };
    if rc != ffi::SUCCESS {
        eprintln!(
            "native_balance: {id_hex} read failed ({})",
            ffi::describe(rc)
        );
        return None;
    }
    Some((id_hex, u128::from_le_bytes(out)))
}

pub(crate) fn status_json() -> String {
    let network = bound_network().unwrap_or_default();
    let state = lock(&STATE);
    let (name, detail) = match &*state {
        Readiness::Ready => ("ready", ""),
        Readiness::Pending(detail) if detail.is_empty() => ("pending", "opening the wallet"),
        Readiness::Pending(detail) => ("pending", detail.as_str()),
        Readiness::Failed(reason) => ("failed", reason.as_str()),
    };
    let (payer, payer_public_key) = WALLET.get().map_or(("", ""), |published| {
        (
            published.payer_hex.as_str(),
            published.payer_public_key.as_str(),
        )
    });
    serde_json::json!({
        "detail": detail,
        "network": network,
        "payer": payer,
        "payer_public_key": payer_public_key,
        "ready": name == "ready",
        "state": name,
    })
    .to_string()
}

#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "test-only link targets for the wallet_ffi symbols; each answers \"no wallet\""
)]
mod wallet_ffi_test_transport {
    use super::ffi;
    use std::ffi::{c_char, c_void};

    #[no_mangle]
    pub extern "C" fn wallet_ffi_open(
        _c: *const c_char,
        _s: *const c_char,
        _seq: *const c_void,
        _p: *const c_char,
        _o: *mut *mut ffi::WalletHandle,
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_create_new(
        _c: *const c_char,
        _s: *const c_char,
        _p: *const c_char,
        _seq: *const c_void,
    ) -> ffi::CreateWalletOutput {
        ffi::CreateWalletOutput {
            wallet: std::ptr::null_mut(),
            mnemonic: std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_get_public_account_initial_key(
        _h: *mut ffi::WalletHandle,
        _a: *const ffi::Bytes32,
        _o: *mut ffi::SigningKeyState,
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn primitives_ffi_free_cstring(_s: *mut c_char) {}

    #[no_mangle]
    pub extern "C" fn wallet_ffi_save(_h: *mut ffi::WalletHandle) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_import_public_account(
        _h: *mut ffi::WalletHandle,
        _k: *const c_char,
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_create_account_public(
        _h: *mut ffi::WalletHandle,
        o: *mut ffi::Bytes32,
    ) -> i32 {
        // SAFETY: the caller passes an out struct it owns.
        unsafe { (*o).data = [7; 32] };
        ffi::SUCCESS
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_get_balance(
        _h: *mut ffi::WalletHandle,
        _a: *const ffi::Bytes32,
        _is_public: bool,
        _o: *mut [u8; 16],
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_get_account_public(
        _h: *mut ffi::WalletHandle,
        _a: *const ffi::Bytes32,
        _o: *mut ffi::Account,
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_free_account_data(_a: *mut ffi::Account) {}

    #[no_mangle]
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the wallet_ffi C signature"
    )]
    pub extern "C" fn wallet_ffi_send_generic_public_transaction(
        _h: *mut ffi::WalletHandle,
        _am: *const ffi::AccountMention,
        _ams: usize,
        _root: usize,
        _m: *const u8,
        _ms: usize,
        _payer: *const ffi::Bytes32,
        _o: *mut ffi::TransactionResult,
    ) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_free_transaction_result(_r: *mut ffi::TransactionResult) {}

    #[no_mangle]
    pub extern "C" fn wallet_ffi_sync_to_block(_h: *mut ffi::WalletHandle, _b: u64) -> i32 {
        ffi::NO_WALLET
    }

    #[no_mangle]
    pub extern "C" fn wallet_ffi_get_current_block_height(
        _h: *mut ffi::WalletHandle,
        _o: *mut u64,
    ) -> i32 {
        ffi::NO_WALLET
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base58_payer_resolves_without_a_wallet() {
        assert_eq!(
            crate::hex::canonical_account_hex("FqNyaKjaeUxjMxJszC88Z6SUUL8pxBgN6qRHC4ZsJjgn")
                .as_deref(),
            Some("dc6857ef4236ef416fb6357c1f9988a7c7558b07492d7284c411b3864a1fccf3")
        );
        assert_eq!(crate::hex::canonical_account_hex("not an account"), None);
    }

    #[test]
    fn status_never_fails_and_starts_pending() {
        let s = status_json();
        assert!(s.contains(r#""state":"pending""#), "got {s}");
        assert!(s.contains(r#""ready":false"#), "got {s}");
    }

    #[test]
    fn a_failed_open_stays_pending_and_says_why() {
        pending("opening the wallet: open /nope/storage.json returned no handle");
        let s = status_json();
        assert!(s.contains(r#""state":"pending""#), "got {s}");
        assert!(s.contains(r#""ready":false"#), "got {s}");
        assert!(s.contains("returned no handle"), "detail is lost: {s}");
        pending("");
    }

    #[test]
    fn the_open_retry_backs_off_but_never_stops() {
        assert_eq!(
            open_retry_interval(Duration::from_secs(0)),
            Duration::from_secs(5)
        );
        assert_eq!(
            open_retry_interval(Duration::from_secs(120)),
            Duration::from_secs(30)
        );
        assert_eq!(
            open_retry_interval(Duration::from_secs(3600)),
            Duration::from_secs(300)
        );
    }

    fn signer(account: [u8; 32]) -> Mention {
        Mention {
            account,
            program: [0; 32],
            kind: MentionKind::Signer,
        }
    }

    #[test]
    fn a_root_index_past_the_mentions_is_refused_before_any_call() {
        assert_eq!(
            send_generic_public_transaction(&[signer([0xAB; 32])], 1, &[1, 2, 3], ""),
            None
        );
        assert_eq!(send_generic_public_transaction(&[], 0, &[1], ""), None);
    }

    #[test]
    fn a_failed_send_is_not_a_submission() {
        let sent = |error: &str, success: bool, tx_hash: &str| SendResult {
            error: error.into(),
            success,
            tx_hash: tx_hash.into(),
        };
        assert!(sent("", true, "ab12").accepted().is_ok());
        assert_eq!(
            sent("key not found", false, "").accepted().unwrap_err(),
            "key not found"
        );
        assert_eq!(sent("", false, "").accepted().unwrap_err(), "send failed");
        assert_eq!(
            sent("", true, "").accepted().unwrap_err(),
            "no tx_hash in the send reply"
        );
        assert_eq!(
            sent("", true, "ab12").to_json(),
            r#"{"error":"","success":true,"tx_hash":"ab12"}"#
        );
        assert_eq!(
            sent("key not found", false, "").to_json(),
            r#"{"error":"key not found","success":false,"tx_hash":""}"#
        );
    }

    #[test]
    fn a_pda_mention_is_authority_seed_and_derived_id() {
        let pda = Mention {
            account: [0xAA; 32],
            program: [0xBB; 32],
            kind: MentionKind::Pda {
                program: [0xCC; 32],
                seed: [0xDD; 32],
            },
        }
        .to_ffi();
        assert_eq!(pda.identity.kind, ffi::KIND_PUBLIC_PDA);
        assert_eq!(pda.identity.account_id.data, [0xAA; 32]);
        assert_eq!(pda.identity.authority.data, [0xCC; 32]);
        assert_eq!(pda.identity.seed.data, [0xDD; 32]);
        assert_eq!(pda.program_account_id.data, [0xBB; 32]);
        assert!(!pda.authorizes);

        let signs = signer([0xAB; 32]).to_ffi();
        assert_eq!(signs.identity.kind, ffi::KIND_PUBLIC);
        assert_eq!(signs.identity.authority.data, [0; 32]);
        assert!(signs.authorizes);

        let declared = Mention {
            account: [1; 32],
            program: [0; 32],
            kind: MentionKind::NoSign,
        }
        .to_ffi();
        assert_eq!(declared.identity.kind, ffi::KIND_PUBLIC_NO_SIGN);
        assert!(!declared.authorizes);
    }

    #[test]
    fn send_errors_name_their_kind() {
        assert!(send_error(ffi::PAYER_CANNOT_FUND).starts_with("insufficient_balance: "));
        assert!(send_error(ffi::WOULD_REVERT).starts_with("would_revert: "));
        assert!(send_error(ffi::KEY_NOT_FOUND).starts_with("no_signing_key: "));
        assert!(send_error(ffi::INVALID_ACCOUNT_ID).starts_with("pda_mismatch: "));
        assert_eq!(send_error(99), "wallet: code 99 (internal error)");
    }

    #[test]
    fn an_initial_key_reads_as_lez_writes_it() {
        let genesis_key = "00346980052d24464b9669f2bd0cdec4d441c3ff3b358ffcc9477a5247a096f84c";
        let key = ffi::SigningKeyState {
            key_type: ffi::KEY_TYPE_SCHNORR,
            key_commitment: ffi::Bytes32 {
                data: crate::hex::hex_to_bytes32(&genesis_key[2..]).unwrap(),
            },
        };
        assert_eq!(key_state_text(&key).as_deref(), Some(genesis_key));
        let unknown = ffi::SigningKeyState { key_type: 1, ..key };
        assert_eq!(key_state_text(&unknown), None);
    }

    #[test]
    fn a_storage_the_wallet_cannot_load_fails_instead_of_waiting() {
        let storage = Path::new("/home/storage.json");
        let OpenError::Fatal(why) = open_error(ffi::STORAGE_ERROR, storage) else {
            panic!("a storage error is retried");
        };
        assert!(
            why.contains("/home/storage.json") && why.contains("another LEZ release"),
            "{why}"
        );
        assert!(
            why.contains(HOME_ENV) && why.contains("restart the module"),
            "{why}"
        );
        assert!(matches!(
            open_error(ffi::WRONG_PASSWORD, storage),
            OpenError::Fatal(_)
        ));
        assert!(matches!(
            open_error(ffi::WALLET_NOT_INITIALIZED, storage),
            OpenError::Retry(_)
        ));
    }

    static PAYER_ENV: Mutex<()> = Mutex::new(());

    #[test]
    fn an_invalid_env_payer_fails_resolution() {
        let _env = lock(&PAYER_ENV);
        let home = temp_home("payer-env");
        std::env::set_var("LEZ_RLN_PAYER", "not an account");
        let got = resolve_payer(&Handle(std::ptr::null_mut()), &home);
        std::env::remove_var("LEZ_RLN_PAYER");
        let err = got.unwrap_err();
        assert!(err.contains("LEZ_RLN_PAYER"), "got {err}");
        assert!(!home.join(PAYER_FILE).exists());
    }

    #[test]
    fn an_unreadable_payer_record_is_an_error_not_a_new_payer() {
        let _env = lock(&PAYER_ENV);
        let home = temp_home("payer-unreadable");
        std::fs::create_dir(home.join(PAYER_FILE)).unwrap();
        let err = resolve_payer(&Handle(std::ptr::null_mut()), &home).unwrap_err();
        assert!(err.starts_with("read "), "got {err}");
        assert!(err.contains(PAYER_FILE), "got {err}");
    }

    #[test]
    fn a_failed_save_records_no_payer() {
        let _env = lock(&PAYER_ENV);
        let home = temp_home("payer-save");
        let err = resolve_payer(&Handle(std::ptr::null_mut()), &home).unwrap_err();
        assert!(err.contains("saving the wallet failed"), "got {err}");
        assert!(!home.join(PAYER_FILE).exists());
    }

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lez-rln-wallet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn env(sequencer: &str, network: &str) -> EnvView {
        EnvView {
            sequencer: sequencer.to_owned(),
            network: network.to_owned(),
        }
    }

    fn selector(selection: Selection) -> Selector {
        Selector {
            selection,
            operator_noted: false,
        }
    }

    fn devnet_sequencer() -> String {
        networks::network("devnet").unwrap().sequencer.clone()
    }

    #[test]
    fn plan_adopts_an_existing_config_whatever_the_env_says() {
        let home = temp_home("plan-adopt");
        std::fs::write(home.join(CONFIG_FILE), "{}").unwrap();
        assert_eq!(
            plan_home(&home, env("http://elsewhere/", "devnet")),
            Plan::Adopt(Binding::Operator)
        );
        std::fs::write(
            home.join(NETWORK_FILE),
            r#"{"network":"devnet","source":"table"}"#,
        )
        .unwrap();
        assert_eq!(
            plan_home(&home, env("", "")),
            Plan::Adopt(Binding::Recorded {
                network: "devnet".into(),
                source: Source::Table
            })
        );
        std::fs::write(home.join(NETWORK_FILE), "garbage").unwrap();
        assert!(matches!(plan_home(&home, env("", "")), Plan::Failed(_)));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn plan_provisions_from_the_sequencer_labelled_or_not() {
        let home = temp_home("plan-seq");
        assert_eq!(
            plan_home(&home, env("http://seq/", "")),
            Plan::Provision {
                sequencer: "http://seq/".into(),
                binding: Binding::Operator
            }
        );
        assert_eq!(
            plan_home(&home, env("http://seq/", "testnet")),
            Plan::Provision {
                sequencer: "http://seq/".into(),
                binding: Binding::Recorded {
                    network: "testnet".into(),
                    source: Source::Env
                },
            }
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn plan_looks_a_bare_network_up_in_the_table() {
        let home = temp_home("plan-net");
        assert_eq!(
            plan_home(&home, env("", "devnet")),
            Plan::Provision {
                sequencer: devnet_sequencer(),
                binding: Binding::Recorded {
                    network: "devnet".into(),
                    source: Source::Table
                },
            }
        );
        let Plan::Failed(reason) = plan_home(&home, env("", "nosuch")) else {
            panic!("an unknown network must fail");
        };
        assert!(reason.contains("unknown network 'nosuch'"), "{reason}");
        assert!(
            reason.contains("devnet"),
            "the refusal lists what is known: {reason}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn plan_with_nothing_configured_awaits_selection() {
        let home = temp_home("plan-await");
        assert_eq!(plan_home(&home, env("", "")), Plan::AwaitSelection);
        let mut sel = selector(Selection::Unresolved);
        assert_eq!(
            apply_plan(&mut sel, home.clone(), Plan::AwaitSelection),
            Action::Await
        );
        assert!(matches!(sel.selection, Selection::Awaiting(_)));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_sequencer_labelled_with_a_network_writes_the_marker() {
        let home = temp_home("env-marker");
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&home, env("http://seq/", "devnet"));
        assert_eq!(
            apply_plan(&mut sel, home.clone(), plan),
            Action::Start(home.clone())
        );
        assert_eq!(
            std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap(),
            wallet_config_json("http://seq/")
        );
        assert_eq!(
            read_marker(&home).unwrap(),
            Some(Binding::Recorded {
                network: "devnet".into(),
                source: Source::Env
            })
        );
        let (reply, _) = select_network(&mut sel, "devnet");
        assert!(reply.accepted);
        assert_eq!(reply.source, "env");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn use_network_before_the_home_is_known_asks_to_retry() {
        let mut sel = selector(Selection::Unresolved);
        let (reply, action) = select_network(&mut sel, "devnet");
        assert!(!reply.accepted && reply.retry, "{reply:?}");
        assert_eq!(action, Action::None);
        assert!(reply.to_json().contains(r#""retry":true"#));
    }

    #[test]
    fn use_network_binds_an_unconfigured_home_from_the_table() {
        let home = temp_home("select-bind");
        let mut sel = selector(Selection::Awaiting(home.clone()));
        let (reply, action) = select_network(&mut sel, " DevNet ");
        assert_eq!(
            reply,
            NetworkReply {
                accepted: true,
                detail: String::new(),
                network: "devnet".into(),
                retry: false,
                source: "table",
            }
        );
        assert_eq!(action, Action::Start(home.clone()));
        assert_eq!(
            std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap(),
            wallet_config_json(&devnet_sequencer())
        );
        assert_eq!(
            read_marker(&home).unwrap(),
            Some(Binding::Recorded {
                network: "devnet".into(),
                source: Source::Table
            })
        );
        let (again, action) = select_network(&mut sel, "devnet");
        assert!(again.accepted);
        assert_eq!(action, Action::None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_shipped_table_knows_the_testnet_and_refuses_the_devnet() {
        let shipped = networks::shipped();
        let testnet = networks::find(&shipped, "testnet").expect("testnet");
        assert_eq!(testnet.sequencer, "https://testnet.lez.logos.co/");
        assert_eq!(testnet.registries.len(), 2);
        assert!(networks::find(&shipped, "devnet").is_none());
        let known: Vec<&str> = shipped.iter().map(|n| n.reference.as_str()).collect();
        assert_eq!(
            unknown_network("devnet", &known),
            "unknown network 'devnet' (known: testnet); set LEZ_RLN_SEQUENCER or LEE_WALLET_HOME_DIR"
        );
        assert_eq!(
            unknown_network("devnet", &[]),
            "unknown network 'devnet' (known: none); set LEZ_RLN_SEQUENCER or LEE_WALLET_HOME_DIR"
        );
    }

    #[test]
    fn an_unknown_network_is_refused_and_writes_nothing() {
        let home = temp_home("select-unknown");
        let mut sel = selector(Selection::Awaiting(home.clone()));
        let (reply, action) = select_network(&mut sel, "nosuch");
        assert!(!reply.accepted && !reply.retry, "{reply:?}");
        assert!(
            reply
                .detail
                .contains("unknown network 'nosuch' (known: devnet"),
            "{}",
            reply.detail
        );
        assert!(reply
            .detail
            .contains("LEZ_RLN_SEQUENCER or LEE_WALLET_HOME_DIR"));
        assert_eq!(action, Action::None);
        assert!(!home.join(CONFIG_FILE).exists());
        assert!(!home.join(NETWORK_FILE).exists());
        assert!(
            matches!(sel.selection, Selection::Awaiting(_)),
            "still selectable"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_home_bound_to_devnet_refuses_testnet() {
        let home = temp_home("select-refuse");
        let mut sel = selector(Selection::Awaiting(home.clone()));
        assert!(select_network(&mut sel, "devnet").0.accepted);
        let (reply, _) = select_network(&mut sel, "testnet");
        assert!(!reply.accepted && !reply.retry);
        assert_eq!(reply.network, "devnet");
        assert!(
            reply
                .detail
                .contains("is bound to network devnet; refusing to re-point it to testnet"),
            "{}",
            reply.detail
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn an_operator_home_accepts_any_network() {
        let home = temp_home("select-operator");
        let mut sel = selector(Selection::Bound {
            home: home.clone(),
            binding: Binding::Operator,
        });
        for reference in ["devnet", "testnet", "anything"] {
            let (reply, action) = select_network(&mut sel, reference);
            assert!(reply.accepted, "{reference}: {reply:?}");
            assert_eq!(reply.source, "operator");
            assert_eq!(reply.network, reference);
            assert_eq!(action, Action::None);
        }
        assert!(sel.operator_noted);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn an_existing_config_is_left_byte_identical() {
        let home = temp_home("select-keep");
        let staged = r#"{"sequencer_addr":"http://staged/","custom":true}"#;
        std::fs::write(home.join(CONFIG_FILE), staged).unwrap();
        let mut sel = selector(Selection::Awaiting(home.clone()));
        let (reply, action) = select_network(&mut sel, "devnet");
        assert!(reply.accepted);
        assert_eq!(reply.source, "operator");
        assert_eq!(action, Action::Start(home.clone()));
        assert_eq!(
            std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap(),
            staged
        );
        assert!(!home.join(NETWORK_FILE).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_failed_home_refuses_without_retry() {
        let mut sel = selector(Selection::Failed("no home".into()));
        let (reply, _) = select_network(&mut sel, "devnet");
        assert!(!reply.accepted && !reply.retry);
        assert!(reply.detail.contains("no home"));
    }

    #[test]
    fn the_sequencer_is_read_from_either_config_shape() {
        let seq = devnet_sequencer();
        assert_eq!(
            sequencer_of_config(&wallet_config_json(&seq)),
            Some(seq.clone())
        );
        let flat = serde_json::json!({ "sequencer_addr": seq }).to_string();
        assert_eq!(sequencer_of_config(&flat), Some(seq));
        assert_eq!(sequencer_of_config(r#"{"sequencers":[]}"#), None);
        assert_eq!(sequencer_of_config(r#"{"sequencer_addr":" "}"#), None);
        assert_eq!(sequencer_of_config("not json"), None);
    }

    #[test]
    fn status_carries_the_network_and_payer_key_fields() {
        let s = status_json();
        assert!(s.contains(r#""network":"#), "got {s}");
        assert!(s.contains(r#""payer_public_key":"#), "got {s}");
    }

    #[test]
    fn a_malformed_payer_is_refused_before_any_call() {
        let out = send_generic_public_transaction(&[signer([0xAB; 32])], 0, &[1, 2, 3], "not-hex");
        assert_eq!(out, None);
    }

    #[test]
    fn table_home_updates_stale_sequencer_and_preserves_storage_and_extra_fields() {
        let home = temp_home("table-stale-seq");
        let stale_url = "http://209.38.241.182:3240/";
        let expected = networks::network("testnet").unwrap().sequencer.clone();
        assert_ne!(
            normalize_sequencer_url(stale_url),
            normalize_sequencer_url(&expected)
        );
        let initial = serde_json::json!({
            "sequencer": { "sequencer_addr": stale_url, "extra_nested": true },
            "sequencer_addr": stale_url,
            "sequencers": [{ "sequencer_addr": stale_url }],
            "custom_keep": 42,
        })
        .to_string();
        std::fs::write(home.join(CONFIG_FILE), &initial).unwrap();
        std::fs::write(
            home.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"table"}"#,
        )
        .unwrap();
        std::fs::write(home.join("storage.json"), "wallet-keys-sentinel").unwrap();

        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&home, env("", ""));
        assert_eq!(
            apply_plan(&mut sel, home.clone(), plan),
            Action::Start(home.clone())
        );

        let updated_raw = std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap();
        let updated: serde_json::Value = serde_json::from_str(&updated_raw).unwrap();
        assert_eq!(updated["sequencer_addr"], expected);
        assert_eq!(updated["sequencer"]["sequencer_addr"], expected);
        assert_eq!(updated["sequencer"]["extra_nested"], true);
        assert_eq!(updated["sequencers"][0]["sequencer_addr"], expected);
        assert_eq!(updated["custom_keep"], 42);
        assert_eq!(sequencer_of_config(&updated_raw), Some(expected));
        assert_eq!(
            std::fs::read_to_string(home.join("storage.json")).unwrap(),
            "wallet-keys-sentinel",
            "wallet keys/storage must never be touched"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn table_home_with_matching_sequencer_is_left_byte_identical() {
        let home = temp_home("table-same-seq");
        let expected = networks::network("testnet").unwrap().sequencer.clone();
        let without_slash = expected.trim_end_matches('/');
        let staged = format!(r#"{{"sequencer_addr":"{without_slash}","kept":1}}"#);
        std::fs::write(home.join(CONFIG_FILE), &staged).unwrap();
        std::fs::write(
            home.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"table"}"#,
        )
        .unwrap();

        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&home, env("", ""));
        assert_eq!(
            apply_plan(&mut sel, home.clone(), plan),
            Action::Start(home.clone())
        );
        assert_eq!(
            std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap(),
            staged
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn table_home_adopted_via_use_network_reconciles_stale_sequencer() {
        let home = temp_home("table-use-network-stale");
        let stale_url = "http://209.38.241.182:3240/";
        let expected = networks::network("testnet").unwrap().sequencer.clone();
        std::fs::write(home.join(CONFIG_FILE), wallet_config_json(stale_url)).unwrap();
        std::fs::write(
            home.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"table"}"#,
        )
        .unwrap();

        let mut sel = selector(Selection::Awaiting(home.clone()));
        let (reply, action) = select_network(&mut sel, "testnet");
        assert!(reply.accepted, "{reply:?}");
        assert_eq!(reply.source, "table");
        assert_eq!(action, Action::Start(home.clone()));
        let updated_raw = std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap();
        assert_eq!(sequencer_of_config(&updated_raw), Some(expected));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn env_and_operator_homes_never_overwrite_custom_sequencer() {
        // 1. source: "env" home labelled with a table network name keeps its custom sequencer.
        let env_home = temp_home("env-custom-seq");
        let custom = wallet_config_json("http://custom-seq:3040/");
        std::fs::write(env_home.join(CONFIG_FILE), &custom).unwrap();
        std::fs::write(
            env_home.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"env"}"#,
        )
        .unwrap();
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&env_home, env("", ""));
        assert_eq!(
            apply_plan(&mut sel, env_home.clone(), plan),
            Action::Start(env_home.clone())
        );
        assert_eq!(
            std::fs::read_to_string(env_home.join(CONFIG_FILE)).unwrap(),
            custom
        );
        let _ = std::fs::remove_dir_all(&env_home);

        // 2. Operator home (no network.json) keeps its custom sequencer.
        let op_home = temp_home("op-custom-seq");
        let op_cfg = r#"{"sequencer_addr":"http://operator-seq:3040/","custom":true}"#;
        std::fs::write(op_home.join(CONFIG_FILE), op_cfg).unwrap();
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&op_home, env("", ""));
        assert_eq!(
            apply_plan(&mut sel, op_home.clone(), plan),
            Action::Start(op_home.clone())
        );
        assert_eq!(
            std::fs::read_to_string(op_home.join(CONFIG_FILE)).unwrap(),
            op_cfg
        );
        let _ = std::fs::remove_dir_all(&op_home);
    }

    #[test]
    fn table_home_with_unknown_network_or_corrupt_config_fails_fast() {
        // 1. Retired/unknown table network fails fast instead of retrying forever.
        let retired = temp_home("table-retired-net");
        std::fs::write(
            retired.join(CONFIG_FILE),
            wallet_config_json("http://old-retired:3040/"),
        )
        .unwrap();
        std::fs::write(
            retired.join(NETWORK_FILE),
            r#"{"network":"retired-net","source":"table"}"#,
        )
        .unwrap();
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&retired, env("", ""));
        let Action::Fail(reason) = apply_plan(&mut sel, retired.clone(), plan) else {
            panic!("retired table network must fail fast");
        };
        assert!(reason.contains("retired-net"), "{reason}");
        assert!(matches!(sel.selection, Selection::Failed(_)));
        let (reply, _) = select_network(&mut sel, "retired-net");
        assert!(!reply.accepted && !reply.retry);
        let _ = std::fs::remove_dir_all(&retired);

        // 2. Corrupt (non-JSON) wallet_config.json on a table home fails fast.
        let corrupt = temp_home("table-corrupt-cfg");
        std::fs::write(corrupt.join(CONFIG_FILE), "not json").unwrap();
        std::fs::write(
            corrupt.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"table"}"#,
        )
        .unwrap();
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&corrupt, env("", ""));
        let Action::Fail(reason) = apply_plan(&mut sel, corrupt.clone(), plan) else {
            panic!("corrupt config must fail fast");
        };
        assert!(reason.contains("not valid JSON"), "{reason}");
        let _ = std::fs::remove_dir_all(&corrupt);

        // 3. Non-object JSON wallet_config.json on a table home fails fast.
        let non_obj = temp_home("table-non-object-cfg");
        std::fs::write(non_obj.join(CONFIG_FILE), "[]").unwrap();
        std::fs::write(
            non_obj.join(NETWORK_FILE),
            r#"{"network":"testnet","source":"table"}"#,
        )
        .unwrap();
        let mut sel = selector(Selection::Unresolved);
        let plan = plan_home(&non_obj, env("", ""));
        let Action::Fail(reason) = apply_plan(&mut sel, non_obj.clone(), plan) else {
            panic!("non-object config must fail fast");
        };
        assert!(reason.contains("expected a JSON object"), "{reason}");
        let _ = std::fs::remove_dir_all(&non_obj);
    }
}
