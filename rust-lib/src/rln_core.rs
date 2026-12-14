use borsh::{BorshDeserialize, BorshSerialize};
use rln_layouts::{config_seed, membership_seed, MembershipState};
use sha2::{Digest, Sha256};

const BN254_R_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn is_field_element_le(bytes: &[u8; 32]) -> bool {
    let mut be = *bytes;
    be.reverse();
    be < BN254_R_BE
}

pub fn check_register(
    config_data: &[u8],
    id_commitment: &[u8; 32],
    rate_limit: u64,
) -> Result<(), String> {
    if *id_commitment == [0u8; 32] {
        return Err("invalid_commitment: the identity commitment is zero".into());
    }
    if !is_field_element_le(id_commitment) {
        return Err(
            "invalid_commitment: the identity commitment is not a BN254 field element \
                    (as little-endian bytes it is >= the modulus)"
                .into(),
        );
    }
    let min = config_field_u64(config_data, CONFIG_OFFSET_MIN_RATE_LIMIT);
    let max = config_field_u64(config_data, CONFIG_OFFSET_MAX_RATE_LIMIT);
    if !(min..=max).contains(&rate_limit) {
        return Err(format!(
            "invalid_rate_limit: {rate_limit} is outside the registry's {min}..={max}"
        ));
    }
    let current = config_field_u64(config_data, CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT);
    let max = config_field_u64(config_data, CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT);
    if current.saturating_add(rate_limit) > max {
        return Err(format!(
            "registry_full: {current} of {max} total rate limit is taken, {rate_limit} more does not fit"
        ));
    }
    if config_field_u64(config_data, CONFIG_OFFSET_NEXT_INDEX) >= rln_layouts::LEAF_CAPACITY {
        return Err(format!(
            "tree_full: all {} leaf indices of the registry are assigned",
            rln_layouts::LEAF_CAPACITY
        ));
    }
    Ok(())
}

pub struct RlnRegisterPlan {
    pub config_account_id: [u8; 32],
    pub treasury_account_id: [u8; 32],
    pub membership_account_id: [u8; 32],
    pub tree_id: [u8; 32],
    /// The config's `next_index` when it was read: the leaf this registration
    /// takes if it is the next one included.
    pub next_leaf_index: u64,
    pub price_per_unit: u128,
}

// Byte offsets of `rln_layouts::ConfigState` (rln-layouts 0.2.0, 136 bytes).
pub const CONFIG_OFFSET_TREE_ID: usize = 0;
pub const CONFIG_OFFSET_PRICE_PER_UNIT: usize = 32;
pub const CONFIG_OFFSET_TREASURY_ACCOUNT_ID: usize = 48;
pub const CONFIG_OFFSET_TOTAL_REGISTRATIONS: usize = 80;
pub const CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT: usize = 88;
pub const CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT: usize = 96;
pub const CONFIG_OFFSET_ACTIVE_DURATION: usize = 104;
pub const CONFIG_OFFSET_GRACE_DURATION: usize = 108;
pub const CONFIG_OFFSET_MIN_RATE_LIMIT: usize = 112;
pub const CONFIG_OFFSET_MAX_RATE_LIMIT: usize = 120;
pub const CONFIG_OFFSET_NEXT_INDEX: usize = 128;

pub const CONFIG_STATE_SIZE: usize = rln_layouts::state::CONFIG_STATE_SIZE;
pub const MEMBERSHIP_STATE_SIZE: usize = rln_layouts::state::MEMBERSHIP_STATE_SIZE;

// The offset table is written for a 136-byte ConfigState and `decode_membership`
// for a 96-byte MembershipState; a layout crate of another size does not build.
const _: () = assert!(CONFIG_STATE_SIZE == 136);
const _: () = assert!(MEMBERSHIP_STATE_SIZE == 96);

pub fn config_field_32(config_data: &[u8], offset: usize) -> [u8; 32] {
    config_data[offset..offset + 32]
        .try_into()
        .expect("invariant: a 32-byte range converts to [u8; 32]")
}

pub fn config_field_u32(config_data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        config_data[offset..offset + 4]
            .try_into()
            .expect("invariant: a 4-byte range converts to [u8; 4]"),
    )
}

pub fn config_field_u64(config_data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        config_data[offset..offset + 8]
            .try_into()
            .expect("invariant: an 8-byte range converts to [u8; 8]"),
    )
}

pub fn config_field_u128(config_data: &[u8], offset: usize) -> u128 {
    u128::from_le_bytes(
        config_data[offset..offset + 16]
            .try_into()
            .expect("invariant: a 16-byte range converts to [u8; 16]"),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlnError {
    InvalidConfig,
    InvalidMembership,
    SerializationError,
}

impl core::fmt::Display for RlnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            RlnError::InvalidConfig => "invalid config account data",
            RlnError::InvalidMembership => "membership account data is not a MembershipState",
            RlnError::SerializationError => "serialization error",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for RlnError {}

const PDA_PREFIX: &[u8; 32] = b"/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00";

fn derive_pda(program_id: &[u8; 32], pda_seed: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 96];
    input[0..32].copy_from_slice(PDA_PREFIX);
    input[32..64].copy_from_slice(program_id);
    input[64..96].copy_from_slice(pda_seed);

    let hash = Sha256::digest(input);
    hash.into()
}

fn serialize_message<T: BorshSerialize>(message: &T) -> Result<Vec<u8>, RlnError> {
    borsh::to_vec(message).map_err(|_| RlnError::SerializationError)
}

pub(crate) fn config_account_id(
    config_data: &[u8],
    registration_program: &[u8; 32],
) -> Result<[u8; 32], String> {
    if config_data.len() != CONFIG_STATE_SIZE {
        return Err(format!(
            "invalid config account data: expected {CONFIG_STATE_SIZE} bytes, got {}",
            config_data.len()
        ));
    }
    let tree_id = config_field_32(config_data, CONFIG_OFFSET_TREE_ID);
    Ok(derive_pda(registration_program, &config_seed(&tree_id)))
}

pub(crate) fn bytes_to_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn register_plan(
    config_data: &[u8],
    registration_program: &[u8; 32],
    id_commitment: &[u8; 32],
) -> Result<RlnRegisterPlan, RlnError> {
    if config_data.len() != CONFIG_STATE_SIZE {
        return Err(RlnError::InvalidConfig);
    }

    let tree_id = config_field_32(config_data, CONFIG_OFFSET_TREE_ID);

    Ok(RlnRegisterPlan {
        config_account_id: derive_pda(registration_program, &config_seed(&tree_id)),
        treasury_account_id: config_field_32(config_data, CONFIG_OFFSET_TREASURY_ACCOUNT_ID),
        membership_account_id: derive_pda(
            registration_program,
            &membership_seed(&tree_id, id_commitment),
        ),
        tree_id,
        next_leaf_index: config_field_u64(config_data, CONFIG_OFFSET_NEXT_INDEX),
        price_per_unit: config_field_u128(config_data, CONFIG_OFFSET_PRICE_PER_UNIT),
    })
}

pub fn register_build_message(
    plan: &RlnRegisterPlan,
    id_commitment: &[u8; 32],
    rate_limit: u64,
    payer: &[u8; 32],
    now_ms: u64,
) -> Result<Vec<u8>, RlnError> {
    let message = rln_layouts::Message::Register {
        tree_id: plan.tree_id,
        id_commitment: *id_commitment,
        rate_limit,
        payer: *payer,
        now_ms,
    };
    serialize_message(&message)
}

pub fn decode_membership(account_data: &[u8]) -> Result<MembershipState, RlnError> {
    if account_data.len() != MEMBERSHIP_STATE_SIZE {
        return Err(RlnError::InvalidMembership);
    }
    MembershipState::try_from_slice(account_data).map_err(|_| RlnError::SerializationError)
}

pub fn membership_status(
    grace_start_ms: u64,
    grace_duration_sec: u32,
    now_ms: u64,
) -> &'static str {
    let grace_ms = rln_layouts::secs_to_millis(grace_duration_sec);
    if rln_layouts::is_expired(grace_start_ms, grace_ms, now_ms) {
        "expired"
    } else if rln_layouts::is_in_grace_period(grace_start_ms, grace_ms, now_ms) {
        "grace_period"
    } else {
        "active"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rln_layouts::{combine_seeds, label_seed, ConfigState};

    fn make_config_state() -> Vec<u8> {
        let cfg = ConfigState {
            tree_id: [0x42; 32],
            price_per_unit: 77_000_000_000_000_000_000,
            treasury_account_id: [0x33; 32],
            total_registrations: 12_345,
            max_total_rate_limit: 1_000_000,
            current_total_rate_limit: 4_242,
            active_duration_for_new_memberships_sec: 100,
            grace_period_duration_for_new_memberships_sec: 10,
            min_rate_limit: 100,
            max_rate_limit: 600,
            next_index: 37,
        };
        borsh::to_vec(&cfg).unwrap()
    }

    fn make_membership() -> MembershipState {
        MembershipState {
            rate_limit: 300,
            id_commitment: [0x77; 32],
            grace_period_start_timestamp_ms: 1_700_000_000_000,
            active_duration_sec: 7_776_000,
            grace_period_duration_sec: 604_800,
            leaf_index: 0x0102_0304,
            holder: [0x88; 32],
        }
    }

    #[test]
    fn config_offsets_match_shared_layout() {
        let bytes = make_config_state();
        assert_eq!(config_field_32(&bytes, CONFIG_OFFSET_TREE_ID), [0x42; 32]);
        assert_eq!(
            config_field_32(&bytes, CONFIG_OFFSET_TREASURY_ACCOUNT_ID),
            [0x33; 32]
        );
        assert_eq!(
            config_field_u128(&bytes, CONFIG_OFFSET_PRICE_PER_UNIT),
            77_000_000_000_000_000_000
        );
        assert_eq!(
            config_field_u64(&bytes, CONFIG_OFFSET_TOTAL_REGISTRATIONS),
            12_345
        );
        assert_eq!(
            config_field_u64(&bytes, CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT),
            1_000_000
        );
        assert_eq!(
            config_field_u64(&bytes, CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT),
            4_242
        );
        assert_eq!(config_field_u32(&bytes, CONFIG_OFFSET_ACTIVE_DURATION), 100);
        assert_eq!(config_field_u32(&bytes, CONFIG_OFFSET_GRACE_DURATION), 10);
        assert_eq!(config_field_u64(&bytes, CONFIG_OFFSET_MIN_RATE_LIMIT), 100);
        assert_eq!(config_field_u64(&bytes, CONFIG_OFFSET_MAX_RATE_LIMIT), 600);
        assert_eq!(config_field_u64(&bytes, CONFIG_OFFSET_NEXT_INDEX), 37);
        assert_eq!(
            CONFIG_OFFSET_NEXT_INDEX + 8,
            CONFIG_STATE_SIZE,
            "the offset table must span the whole config, with nothing after it"
        );
        assert_eq!(bytes.len(), 136);
        assert_eq!(bytes.len(), CONFIG_STATE_SIZE);
    }

    #[test]
    fn a_config_of_another_generation_is_refused() {
        let program = [0x55; 32];
        let good = make_config_state();
        assert_eq!(good.len(), CONFIG_STATE_SIZE);

        for stale_len in [135usize, 137, 160, 240, 296] {
            let mut stale = good.clone();
            stale.resize(stale_len, 0);
            assert!(
                matches!(
                    register_plan(&stale, &program, &[0x77; 32]),
                    Err(RlnError::InvalidConfig)
                ),
                "a {stale_len}-byte config must be refused before registering"
            );
        }

        assert!(register_plan(&good, &program, &[0x77; 32]).is_ok());
    }

    #[test]
    fn a_membership_decodes_with_its_leaf_index() {
        let bytes = borsh::to_vec(&make_membership()).unwrap();
        assert_eq!(bytes.len(), 96);
        assert_eq!(bytes.len(), MEMBERSHIP_STATE_SIZE);
        let m = decode_membership(&bytes).unwrap();
        assert_eq!(m, make_membership());
        assert_eq!(m.leaf_index, 0x0102_0304);
        assert_eq!(m.holder, [0x88; 32]);
    }

    #[test]
    fn a_membership_of_another_size_is_refused() {
        let good = borsh::to_vec(&make_membership()).unwrap();
        for len in [0usize, 56, 64, 95, 97] {
            let mut other = good.clone();
            other.resize(len, 0);
            assert_eq!(
                decode_membership(&other).err(),
                Some(RlnError::InvalidMembership),
                "a {len}-byte membership must be refused, not decoded"
            );
        }
    }

    #[test]
    fn membership_status_boundaries() {
        assert_eq!(membership_status(1_000, 50, 999), "active");
        assert_eq!(membership_status(1_000, 50, 1_000), "grace_period");
        assert_eq!(membership_status(1_000, 50, 50_999), "grace_period");
        assert_eq!(membership_status(1_000, 50, 51_000), "expired");
    }

    #[test]
    fn a_thirty_day_membership_is_active_an_hour_in() {
        const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
        let registered_ms = 1_700_000_000_000u64;
        let start_ms = registered_ms + 30 * DAY_MS;
        let grace_sec = 7 * 24 * 60 * 60;

        assert_eq!(
            membership_status(start_ms, grace_sec, registered_ms + 3_600_000),
            "active"
        );
        assert_eq!(
            membership_status(start_ms, grace_sec, registered_ms + 31 * DAY_MS),
            "grace_period"
        );
        assert_eq!(
            membership_status(start_ms, grace_sec, registered_ms + 38 * DAY_MS),
            "expired"
        );
    }

    #[test]
    fn field_elements_are_read_little_endian() {
        let mut ok = [0xffu8; 32];
        ok[31] = 0x00;
        assert!(is_field_element_le(&ok));
        let mut bad = [0x00u8; 32];
        bad[31] = 0x31;
        assert!(!is_field_element_le(&bad));
        let mut r = BN254_R_BE;
        r.reverse();
        assert!(
            !is_field_element_le(&r),
            "the modulus itself is not an element"
        );
        let mut below = BN254_R_BE;
        below[31] = 0x00;
        below.reverse();
        assert!(is_field_element_le(&below));
    }

    #[test]
    fn check_register_refuses_what_the_guest_would() {
        let config = make_config_state();
        let (min_rate, max_rate) = (
            config_field_u64(&config, CONFIG_OFFSET_MIN_RATE_LIMIT),
            config_field_u64(&config, CONFIG_OFFSET_MAX_RATE_LIMIT),
        );
        let good = [0x01u8; 32];
        assert!(check_register(&config, &good, min_rate).is_ok());
        assert!(check_register(&config, &good, max_rate).is_ok());
        let mut bad = [0x01u8; 32];
        bad[31] = 0xff;
        assert!(check_register(&config, &bad, min_rate)
            .unwrap_err()
            .starts_with("invalid_commitment"));
        assert!(check_register(&config, &[0u8; 32], min_rate)
            .unwrap_err()
            .starts_with("invalid_commitment"));
        assert_eq!(
            check_register(&config, &good, min_rate - 1).unwrap_err(),
            "invalid_rate_limit: 99 is outside the registry's 100..=600"
        );
        assert!(check_register(&config, &good, max_rate + 1)
            .unwrap_err()
            .starts_with("invalid_rate_limit"));
        let mut full = config;
        let max = config_field_u64(&full, CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT);
        full[CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT..CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT + 8]
            .copy_from_slice(&max.to_le_bytes());
        assert!(check_register(&full, &good, min_rate)
            .unwrap_err()
            .starts_with("registry_full"));
        let mut no_leaf = make_config_state();
        no_leaf[CONFIG_OFFSET_NEXT_INDEX..CONFIG_OFFSET_NEXT_INDEX + 8]
            .copy_from_slice(&rln_layouts::LEAF_CAPACITY.to_le_bytes());
        assert!(check_register(&no_leaf, &good, min_rate)
            .unwrap_err()
            .starts_with("tree_full"));
        no_leaf[CONFIG_OFFSET_NEXT_INDEX..CONFIG_OFFSET_NEXT_INDEX + 8]
            .copy_from_slice(&(rln_layouts::LEAF_CAPACITY - 1).to_le_bytes());
        assert!(check_register(&no_leaf, &good, min_rate).is_ok());
    }

    #[test]
    fn check_register_reads_the_registry_bounds() {
        let mut config = make_config_state();
        config[CONFIG_OFFSET_MIN_RATE_LIMIT..CONFIG_OFFSET_MIN_RATE_LIMIT + 8]
            .copy_from_slice(&20u64.to_le_bytes());
        config[CONFIG_OFFSET_MAX_RATE_LIMIT..CONFIG_OFFSET_MAX_RATE_LIMIT + 8]
            .copy_from_slice(&100u64.to_le_bytes());
        let good = [0x01u8; 32];
        assert!(check_register(&config, &good, 20).is_ok());
        assert!(check_register(&config, &good, 100).is_ok());
        assert!(check_register(&config, &good, 19)
            .unwrap_err()
            .starts_with("invalid_rate_limit"));
        assert_eq!(
            check_register(&config, &good, 101).unwrap_err(),
            "invalid_rate_limit: 101 is outside the registry's 20..=100"
        );
    }

    #[test]
    fn register_plan_derives_the_accounts_and_reads_the_config() {
        let config = make_config_state();
        let program = [0xAA; 32];
        let plan = register_plan(&config, &program, &[0x77; 32]).unwrap();
        assert_eq!(plan.tree_id, [0x42; 32]);
        assert_eq!(plan.treasury_account_id, [0x33; 32]);
        assert_eq!(plan.next_leaf_index, 37, "the config's next_index");
        assert_eq!(plan.price_per_unit, 77_000_000_000_000_000_000);
        let tree_id = [0x42; 32];
        assert_eq!(
            plan.config_account_id,
            derive_pda(&program, &combine_seeds(&[&label_seed("config"), &tree_id]))
        );
        assert_eq!(
            plan.config_account_id,
            config_account_id(&config, &program).unwrap()
        );
        assert!(config_account_id(&config[..CONFIG_STATE_SIZE - 1], &program).is_err());
        assert_eq!(
            plan.membership_account_id,
            derive_pda(
                &program,
                &combine_seeds(&[&label_seed("membership"), &tree_id, &[0x77; 32]])
            )
        );
    }

    #[test]
    fn register_message_bytes_pin() {
        let mut plan = register_plan(&make_config_state(), &[0xAA; 32], &[0xCD; 32]).unwrap();
        plan.tree_id = [0xAB; 32];
        let bytes =
            register_build_message(&plan, &[0xCD; 32], 0x1_0000_0002, &[0xEE; 32], 0x0A0B).unwrap();
        assert_eq!(bytes.len(), 1 + 32 + 32 + 8 + 32 + 8);
        assert_eq!(
            bytes[0], 1,
            "Register is variant 1: Initialize, Register, Slash, Extend, Erase, InitMembership, \
             Release, ChargeRenewal"
        );
        assert_eq!(&bytes[1..33], &[0xABu8; 32], "tree_id");
        assert_eq!(&bytes[33..65], &[0xCDu8; 32], "id_commitment");
        assert_eq!(
            &bytes[65..73],
            &[2, 0, 0, 0, 1, 0, 0, 0],
            "rate_limit u64 LE"
        );
        assert_eq!(&bytes[73..105], &[0xEEu8; 32], "payer");
        assert_eq!(
            &bytes[105..113],
            &[0x0B, 0x0A, 0, 0, 0, 0, 0, 0],
            "now_ms u64 LE"
        );
    }

    #[test]
    fn register_message_round_trips_through_borsh() {
        let plan = register_plan(&make_config_state(), &[0xAA; 32], &[0xCD; 32]).unwrap();
        let bytes = register_build_message(&plan, &[0xCD; 32], 200, &[0xEE; 32], 9_999).unwrap();
        let rln_layouts::Message::Register {
            tree_id,
            id_commitment,
            rate_limit,
            payer,
            now_ms,
        } = rln_layouts::Message::try_from_slice(&bytes).expect("decodes")
        else {
            panic!("expected a Register message");
        };
        assert_eq!(tree_id, [0x42; 32]);
        assert_eq!(id_commitment, [0xCD; 32]);
        assert_eq!(rate_limit, 200);
        assert_eq!(payer, [0xEE; 32]);
        assert_eq!(now_ms, 9_999);
    }
}
