use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rand_chacha::ChaCha20Rng;
use rln::prelude::{CanonicalSerialize, Fr, IdentityKeys, PoseidonHash};

use crate::rln_core as native;
use native::bytes_to_hex;

fn fr_to_bytes_le(fr: &Fr) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    fr.serialize_compressed(bytes.as_mut_slice())
        .expect("Fr canonical form is exactly 32 bytes");
    bytes
}

struct Deployment {
    sequencer: String,
    config_account: [u8; 32],
    tree_id_hex: String,
    registration_program_id_hex: String,
}

const DEFAULT_DEPLOYMENT: &str = "testnet-faucet-260908";

fn testnet() -> Option<Deployment> {
    if std::env::var("LEZ_RLN_TESTNET_TESTS").ok().as_deref() != Some("1") {
        eprintln!(
            "testnet test skipped: set LEZ_RLN_TESTNET_TESTS=1 to run against the live registry"
        );
        return None;
    }
    let name = std::env::var("LEZ_RLN_TESTNET_DEPLOYMENT")
        .unwrap_or_else(|_| DEFAULT_DEPLOYMENT.to_string());
    let checkout = std::env::var("LEZ_RLN_CHECKOUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../logos-lez-rln"));
    let path = checkout
        .join("deployments")
        .join(&name)
        .join("deployment.json");
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("deployment record {}: {e}", path.display())),
    )
    .expect("deployment.json parses");
    let field = |key: &str| {
        doc.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("deployment.json lacks {key}"))
            .to_string()
    };
    Some(Deployment {
        sequencer: field("sequencer"),
        config_account: crate::base58::decode32(&field("config_account")).expect("base58"),
        tree_id_hex: field("tree_id"),
        registration_program_id_hex: field("registration_program_id"),
    })
}

fn rpc(sequencer: &str, method: &str, params: &serde_json::Value) -> serde_json::Value {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params
    })
    .to_string();
    let output = Command::new("curl")
        .args([
            "-sS",
            "-m",
            "60",
            "-X",
            "POST",
            sequencer,
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &body,
        ])
        .output()
        .expect("curl must be installed for testnet tests");
    assert!(
        output.status.success(),
        "curl {method}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("well-formed JSON-RPC reply");
    assert!(
        doc.get("error").is_none(),
        "rpc {method} error: {}",
        doc["error"]
    );
    doc.get("result").cloned().expect("JSON-RPC result")
}

fn get_actor_states(sequencer: &str, id: &[u8; 32]) -> Vec<([u8; 32], Vec<u8>)> {
    let result = rpc(
        sequencer,
        "getAccount",
        &serde_json::json!([crate::base58::encode32(id)]),
    );
    if result.is_null() {
        return Vec::new();
    }
    let states = result["data"]["actor_states"]
        .as_object()
        .expect("an existing account carries data.actor_states");
    states
        .iter()
        .map(|(program, bytes)| {
            let data: Vec<u8> = bytes
                .as_array()
                .expect("actor state byte array")
                .iter()
                .map(|v| v.as_u64().expect("byte") as u8)
                .collect();
            (crate::base58::decode32(program).expect("base58"), data)
        })
        .collect()
}

fn get_shard(sequencer: &str, id: &[u8; 32], program: &[u8; 32]) -> Option<Vec<u8>> {
    get_actor_states(sequencer, id)
        .into_iter()
        .find(|(p, data)| p == program && !data.is_empty())
        .map(|(_, data)| data)
}

fn fetch_config(dep: &Deployment) -> (Vec<u8>, [u8; 32]) {
    let mut program_shards: Vec<_> = get_actor_states(&dep.sequencer, &dep.config_account)
        .into_iter()
        .filter(|(p, data)| *p != [0u8; 32] && !data.is_empty())
        .collect();
    assert_eq!(
        program_shards.len(),
        1,
        "the config holds exactly one program's state"
    );
    let (program, data) = program_shards.remove(0);
    (data, program)
}

fn chain_now_ms(dep: &Deployment) -> u64 {
    crate::fee_state::fetch_head_timestamp(&dep.sequencer)
        .unwrap_or_else(|e| panic!("head block timestamp from {}: {e}", dep.sequencer))
}

#[test]
fn testnet_config_account_matches_deployment_and_bounds_decode() {
    let Some(dep) = testnet() else { return };
    let (data, owner) = fetch_config(&dep);

    assert_eq!(
        data.len(),
        native::CONFIG_STATE_SIZE,
        "config size {} is not this layout",
        data.len()
    );
    assert_eq!(
        bytes_to_hex(&owner),
        dep.registration_program_id_hex,
        "the config's shard is the registration program's"
    );
    assert_eq!(
        bytes_to_hex(&native::config_field_32(
            &data,
            native::CONFIG_OFFSET_TREE_ID
        )),
        dep.tree_id_hex
    );

    let max_total = native::config_field_u64(&data, native::CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT);
    let current = native::config_field_u64(&data, native::CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT);
    let price = native::config_field_u128(&data, native::CONFIG_OFFSET_PRICE_PER_UNIT);
    let registrations = native::config_field_u64(&data, native::CONFIG_OFFSET_TOTAL_REGISTRATIONS);
    let active = native::config_field_u32(&data, native::CONFIG_OFFSET_ACTIVE_DURATION);
    let grace = native::config_field_u32(&data, native::CONFIG_OFFSET_GRACE_DURATION);
    let min_rate = native::config_field_u64(&data, native::CONFIG_OFFSET_MIN_RATE_LIMIT);
    let max_rate = native::config_field_u64(&data, native::CONFIG_OFFSET_MAX_RATE_LIMIT);
    let next_index = native::config_field_u64(&data, native::CONFIG_OFFSET_NEXT_INDEX);
    assert!(
        0 < min_rate && min_rate <= max_rate,
        "registry bounds {min_rate}..={max_rate}"
    );
    assert!(max_total >= min_rate, "capacity fits at least one member");
    assert!(
        current <= max_total,
        "used {current} within capacity {max_total}"
    );
    assert!(price > 0, "priced registration");
    assert!(active > 0 && grace > 0, "nonzero lifecycle durations");
    assert!(
        registrations <= next_index,
        "{registrations} open memberships, but only {next_index} leaf indices assigned"
    );
    assert!(next_index <= rln_layouts::LEAF_CAPACITY);
    eprintln!(
        "live config: {registrations} registrations, next leaf {next_index}, rate \
         {current}/{max_total}, price {price}, active {active}, grace {grace}"
    );
}

#[test]
fn testnet_register_plan_derives_the_deployed_accounts() {
    let Some(dep) = testnet() else { return };
    let (config_data, owner) = fetch_config(&dep);

    let plan = native::register_plan(&config_data, &owner, &[0x11; 32]).unwrap();
    assert_eq!(
        plan.config_account_id, dep.config_account,
        "config PDA re-derivation must round-trip to the deployed account"
    );
    assert!(plan.next_leaf_index <= rln_layouts::LEAF_CAPACITY);
    eprintln!("live config: next_leaf_index {}", plan.next_leaf_index);
}

#[test]
fn testnet_head_block_timestamp_is_live_chain_time() {
    let Some(dep) = testnet() else { return };
    let chain_ms = chain_now_ms(&dep);
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let drift = wall_ms.abs_diff(chain_ms);
    assert!(
        drift < 7 * 24 * 3600 * 1000,
        "chain clock {chain_ms} vs wall {wall_ms}: unit change or dead sequencer"
    );
    eprintln!("live clock: {chain_ms} (drift {}s)", drift / 1000);
}

#[test]
fn testnet_membership_read_absent_or_decodes_with_live_state() {
    let Some(dep) = testnet() else { return };
    let (config_data, owner) = fetch_config(&dep);

    let identity_keys = IdentityKeys::generate_seeded::<PoseidonHash, ChaCha20Rng>(&[0x5A; 32]);
    let id_commitment = fr_to_bytes_le(&identity_keys.id_commitment());
    let plan = native::register_plan(&config_data, &owner, &id_commitment).unwrap();

    match get_shard(&dep.sequencer, &plan.membership_account_id, &owner) {
        None => eprintln!(
            "live membership: {} absent (never registered / erased)",
            bytes_to_hex(&plan.membership_account_id)
        ),
        Some(data) => {
            let membership = native::decode_membership(&data).unwrap();
            assert_eq!(membership.id_commitment, id_commitment);
            let cfg = &config_data;
            assert!(
                membership.rate_limit
                    >= native::config_field_u64(cfg, native::CONFIG_OFFSET_MIN_RATE_LIMIT)
            );
            assert!(
                membership.rate_limit
                    <= native::config_field_u64(cfg, native::CONFIG_OFFSET_MAX_RATE_LIMIT)
            );
            assert!(
                membership.leaf_index < plan.next_leaf_index,
                "leaf {} was assigned before the config's next_index {}",
                membership.leaf_index,
                plan.next_leaf_index
            );
            let state = native::membership_status(
                membership.grace_period_start_timestamp_ms,
                membership.grace_period_duration_sec,
                chain_now_ms(&dep),
            );
            eprintln!(
                "live membership: leaf {} rate {} state {state}",
                membership.leaf_index, membership.rate_limit
            );
        }
    }
}

#[test]
fn testnet_fee_state_is_a_live_quote() {
    if std::env::var("LEZ_RLN_TESTNET_TESTS").ok().as_deref() != Some("1") {
        eprintln!(
            "testnet test skipped: set LEZ_RLN_TESTNET_TESTS=1 to run against the live registry"
        );
        return;
    }
    let sequencer = std::env::var("LEZ_RLN_TESTNET_FEE_SEQUENCER").unwrap_or_else(|_| {
        crate::networks::network("testnet")
            .expect("testnet is in the table")
            .sequencer
            .clone()
    });
    let raw = crate::fee_state::fetch(&sequencer)
        .unwrap_or_else(|e| panic!("getFeeState against {sequencer}: {e}"));
    let quote: serde_json::Value = serde_json::from_str(&raw).expect("the quote is JSON");
    let field = |key: &str| {
        quote
            .get(key)
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| panic!("{key} missing: {raw}"))
    };
    assert!(field("next_base_fee_exec_ceiling") >= field("next_base_fee_exec_floor"));
    assert!(field("next_base_fee_stor_ceiling") >= field("next_base_fee_stor_floor"));
    assert!(field("height") > 0, "{raw}");
    eprintln!("{sequencer}: {raw}");
}
