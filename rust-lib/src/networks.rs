use std::sync::OnceLock;

use serde::Deserialize;

use crate::base58;
use crate::rln_core::bytes_to_hex;

const TABLE_JSON: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/networks.json"));

// The lookups are tested on networks of their own: the table lists only the hosted chains that
// run this module's LEZ release, and may list none.
#[cfg(test)]
const TEST_TABLE_JSON: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/networks.test.json"));

const FORMAT: &str = "lez-rln-networks";

#[derive(Deserialize)]
struct Table {
    format: String,
    version: u32,
    networks: Vec<Network>,
}

#[derive(Deserialize)]
pub(crate) struct Network {
    pub(crate) reference: String,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "descriptive; read by the tests and by humans")
    )]
    pub(crate) description: String,
    pub(crate) sequencer: String,
    pub(crate) registries: Vec<Registry>,
}

#[derive(Deserialize)]
pub(crate) struct Registry {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "identifies the deployment for whoever edits the table"
        )
    )]
    pub(crate) deployment: String,
    pub(crate) config_account: String,
    pub(crate) tree_id: String,
    pub(crate) registration_program_id: String,
    pub(crate) merkle_program_id: String,
}

fn parse(raw: &str) -> Result<Vec<Network>, String> {
    let table: Table = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if table.format != FORMAT {
        return Err(format!("format is '{}', expected '{FORMAT}'", table.format));
    }
    if table.version != 1 {
        return Err(format!("version {} is not supported", table.version));
    }
    Ok(table.networks)
}

fn table() -> &'static [Network] {
    #[cfg(not(test))]
    let raw = TABLE_JSON;
    #[cfg(test)]
    let raw = TEST_TABLE_JSON;
    static TABLE: OnceLock<Vec<Network>> = OnceLock::new();
    TABLE.get_or_init(|| {
        parse(raw).unwrap_or_else(|e| {
            eprintln!("lez-rln networks: the embedded networks.json is unusable: {e}");
            Vec::new()
        })
    })
}

pub(crate) fn network(reference: &str) -> Option<&'static Network> {
    find(table(), reference)
}

pub(crate) fn find<'a>(networks: &'a [Network], reference: &str) -> Option<&'a Network> {
    networks.iter().find(|n| n.reference == reference)
}

#[cfg(test)]
pub(crate) fn shipped() -> Vec<Network> {
    parse(TABLE_JSON).expect("networks.json")
}

pub(crate) fn registry_of_config(
    config_hex: &str,
) -> Option<(&'static Network, &'static Registry)> {
    let target = crate::hex::canonical_account_hex(config_hex)?;
    table().iter().find_map(|n| {
        n.registries
            .iter()
            .find(|r| {
                base58::decode32(&r.config_account).is_some_and(|b| bytes_to_hex(&b) == target)
            })
            .map(|r| (n, r))
    })
}

#[cfg(test)]
pub(crate) fn network_of_config(config_hex: &str) -> Option<&'static Network> {
    registry_of_config(config_hex).map(|(network, _)| network)
}

pub(crate) fn known_references() -> Vec<&'static str> {
    table().iter().map(|n| n.reference.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables() -> [Vec<Network>; 2] {
        [
            shipped(),
            parse(TEST_TABLE_JSON).expect("networks.test.json"),
        ]
    }

    #[test]
    fn the_embedded_tables_parse() {
        let [_, fixture] = tables();
        assert!(!fixture.is_empty());
        assert_eq!(table().len(), fixture.len());
    }

    #[test]
    fn a_foreign_format_or_version_is_refused() {
        assert!(parse(r#"{"format":"other","version":1,"networks":[]}"#).is_err());
        assert!(parse(r#"{"format":"lez-rln-networks","version":2,"networks":[]}"#).is_err());
        assert!(parse("not json").is_err());
    }

    #[test]
    fn references_are_lowercase_caip2_and_unique() {
        for networks in tables() {
            let refs: Vec<&str> = networks.iter().map(|n| n.reference.as_str()).collect();
            for r in &refs {
                assert!(
                    !r.is_empty()
                        && r.len() <= 32
                        && r.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "'{r}' is not a CAIP-2 reference"
                );
                assert_eq!(*r, r.to_ascii_lowercase(), "'{r}' is not lowercase");
            }
            let mut sorted = refs.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), refs.len(), "duplicate reference in {refs:?}");
        }
    }

    #[test]
    fn config_accounts_decode_and_are_unique() {
        for networks in tables() {
            check_config_accounts(&networks);
        }
    }

    fn check_config_accounts(networks: &[Network]) {
        let mut seen = Vec::new();
        for n in networks {
            assert!(
                !n.registries.is_empty(),
                "{} lists no registry",
                n.reference
            );
            for r in &n.registries {
                let bytes = base58::decode32(&r.config_account).unwrap_or_else(|| {
                    panic!("{}: {} is not base58", r.deployment, r.config_account)
                });
                let hex = bytes_to_hex(&bytes);
                assert!(!seen.contains(&hex), "{} listed twice", r.config_account);
                seen.push(hex);
                for id in [&r.tree_id, &r.registration_program_id, &r.merkle_program_id] {
                    assert!(
                        crate::hex::hex_to_bytes32(id).is_some(),
                        "{}: {id} is not 32-byte hex",
                        r.deployment
                    );
                }
                assert!(!r.deployment.is_empty());
            }
        }
    }

    #[test]
    fn sequencers_are_http_urls_with_a_trailing_slash() {
        for n in tables().iter().flatten() {
            let s = &n.sequencer;
            assert!(
                (s.starts_with("http://") || s.starts_with("https://")) && s.ends_with('/'),
                "{}: sequencer '{s}'",
                n.reference
            );
            assert!(
                !n.description.is_empty(),
                "{} has no description",
                n.reference
            );
        }
    }

    #[test]
    fn every_registry_resolves_to_its_network() {
        for n in table() {
            assert_eq!(
                network(&n.reference).map(|m| m.reference.as_str()),
                Some(n.reference.as_str())
            );
            for r in &n.registries {
                let hex = bytes_to_hex(&base58::decode32(&r.config_account).expect("base58"));
                for config in [
                    hex.clone(),
                    hex.to_ascii_uppercase(),
                    format!("0x{hex}"),
                    r.config_account.clone(),
                ] {
                    assert_eq!(
                        network_of_config(&config).map(|m| m.reference.as_str()),
                        Some(n.reference.as_str()),
                        "{}: {config}",
                        r.deployment
                    );
                    let (net, reg) = registry_of_config(&config).expect("registry_of_config");
                    assert_eq!(net.reference, n.reference);
                    assert_eq!(reg.deployment, r.deployment);
                }
            }
        }
    }

    #[test]
    fn unknown_or_miscased_lookups_find_nothing() {
        assert!(network_of_config(&"ab".repeat(32)).is_none());
        assert!(network("mainnet").is_none());
        let first = &table()[0].reference;
        assert!(
            network(&first.to_ascii_uppercase()).is_none(),
            "lookups are exact; callers lowercase"
        );
    }
}
