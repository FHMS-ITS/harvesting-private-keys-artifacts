use serde::{Deserialize, Serialize};

/// Tier-(iii) EVM L1 chains the extractor supports. Each variant names the
/// `bn.sources.source` string this chain writes to; that name is also the
/// per-source scope axis for `bn.attempts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    /// Ethereum mainnet (chain_id = 1).
    Ethereum,
    /// Gnosis Chain (chain_id = 100).
    Gnosis,
    /// Polygon PoS (chain_id = 137).
    Polygon,
    /// BNB Smart Chain (chain_id = 56).
    Bsc,
}

impl Chain {
    pub fn source_name(self) -> &'static str {
        match self {
            Chain::Ethereum => "eth-mainnet",
            Chain::Gnosis => "eth-gnosis",
            Chain::Polygon => "eth-polygon",
            Chain::Bsc => "eth-bsc",
        }
    }

    pub fn chain_label(self) -> &'static str {
        match self {
            Chain::Ethereum => "ethereum",
            Chain::Gnosis => "gnosis",
            Chain::Polygon => "polygon",
            Chain::Bsc => "bsc",
        }
    }

    pub fn chain_id(self) -> u64 {
        match self {
            Chain::Ethereum => 1,
            Chain::Gnosis => 100,
            Chain::Polygon => 137,
            Chain::Bsc => 56,
        }
    }

    pub fn default_reorg_window(self) -> usize {
        match self {
            Chain::Ethereum => 128,
            Chain::Gnosis => 128,
            Chain::Bsc => 64,
            Chain::Polygon => 512,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_names_match_registered_sources() {
        assert_eq!(Chain::Ethereum.source_name(), "eth-mainnet");
        assert_eq!(Chain::Gnosis.source_name(), "eth-gnosis");
        assert_eq!(Chain::Polygon.source_name(), "eth-polygon");
        assert_eq!(Chain::Bsc.source_name(), "eth-bsc");
        for chain in [Chain::Ethereum, Chain::Gnosis, Chain::Polygon, Chain::Bsc] {
            assert!(
                !chain.source_name().starts_with('@'),
                "source starts with @ — reserved"
            );
        }
    }

    #[test]
    fn chain_labels_are_chain_names_not_sources() {
        assert_eq!(Chain::Ethereum.chain_label(), "ethereum");
        assert_eq!(Chain::Gnosis.chain_label(), "gnosis");
        assert_eq!(Chain::Polygon.chain_label(), "polygon");
        assert_eq!(Chain::Bsc.chain_label(), "bsc");
        for chain in [Chain::Ethereum, Chain::Gnosis, Chain::Polygon, Chain::Bsc] {
            assert_ne!(chain.chain_label(), chain.source_name());
        }
    }

    #[test]
    fn reorg_window_matches_adr_0014_table() {
        assert_eq!(Chain::Ethereum.default_reorg_window(), 128);
        assert_eq!(Chain::Gnosis.default_reorg_window(), 128);
        assert_eq!(Chain::Bsc.default_reorg_window(), 64);
        assert_eq!(Chain::Polygon.default_reorg_window(), 512);
    }

    #[test]
    fn chain_ids_are_canonical() {
        assert_eq!(Chain::Ethereum.chain_id(), 1);
        assert_eq!(Chain::Gnosis.chain_id(), 100);
        assert_eq!(Chain::Polygon.chain_id(), 137);
        assert_eq!(Chain::Bsc.chain_id(), 56);
    }
}
