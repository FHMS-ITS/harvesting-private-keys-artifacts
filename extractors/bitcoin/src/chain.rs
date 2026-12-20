/// The registered `bn.sources` string this run extracts for. A validated
/// enum over the closed fork table: an unknown `--source` is a loud startup
/// error, not a default (strict-correctness — replaces the old
/// `default_value = "bitcoin"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Source {
    #[value(name = "bitcoin")]
    Bitcoin,
    #[value(name = "litecoin")]
    Litecoin,
    #[value(name = "dogecoin")]
    Dogecoin,
    #[value(name = "bitcoin-cash")]
    BitcoinCash,
    #[value(name = "bitcoin-sv")]
    BitcoinSv,
    #[value(name = "bitcoin-gold")]
    BitcoinGold,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Bitcoin => "bitcoin",
            Source::Litecoin => "litecoin",
            Source::Dogecoin => "dogecoin",
            Source::BitcoinCash => "bitcoin-cash",
            Source::BitcoinSv => "bitcoin-sv",
            Source::BitcoinGold => "bitcoin-gold",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighashFamily {
    Core,
    Forkid { fork_id: u32, fork_height: u32 },
}

const BCH_UAHF_HEIGHT: u32 = 478_559;

const BTG_FORK_HEIGHT: u32 = 491_407;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParams {
    pub source: Source,
    pub sighash_family: SighashFamily,
}

impl ChainParams {
    pub fn for_source(source: Source) -> ChainParams {
        let sighash_family = match source {
            Source::Bitcoin | Source::Litecoin | Source::Dogecoin => SighashFamily::Core,
            Source::BitcoinCash | Source::BitcoinSv => SighashFamily::Forkid {
                fork_id: 0,
                fork_height: BCH_UAHF_HEIGHT,
            },
            Source::BitcoinGold => SighashFamily::Forkid {
                fork_id: 79,
                fork_height: BTG_FORK_HEIGHT,
            },
        };
        ChainParams {
            source,
            sighash_family,
        }
    }

    pub fn forkid_at(&self, height: u32) -> Option<u32> {
        match self.sighash_family {
            SighashFamily::Core => None,
            SighashFamily::Forkid {
                fork_id,
                fork_height,
            } => {
                if height >= fork_height {
                    Some(fork_id)
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    #[test]
    fn parses_every_supported_source_by_kebab_name() {
        for (name, want) in [
            ("bitcoin", Source::Bitcoin),
            ("litecoin", Source::Litecoin),
            ("dogecoin", Source::Dogecoin),
            ("bitcoin-cash", Source::BitcoinCash),
            ("bitcoin-sv", Source::BitcoinSv),
            ("bitcoin-gold", Source::BitcoinGold),
        ] {
            let got = Source::from_str(name, true).expect("known source parses");
            assert_eq!(got, want, "{name} parses to the right variant");
            assert_eq!(got.as_str(), name, "as_str round-trips the kebab name");
        }
    }

    #[test]
    fn unknown_source_is_an_error() {
        assert!(
            Source::from_str("ethereum", true).is_err(),
            "an unsupported source must be a loud error, not a default",
        );
        assert!(Source::from_str("", true).is_err());
    }

    #[test]
    fn core_chains_never_use_forkid() {
        for src in [Source::Bitcoin, Source::Litecoin, Source::Dogecoin] {
            let cp = ChainParams::for_source(src);
            assert_eq!(cp.sighash_family, SighashFamily::Core);
            assert_eq!(cp.forkid_at(0), None);
            assert_eq!(
                cp.forkid_at(u32::MAX),
                None,
                "{:?} stays Core at every height",
                src
            );
        }
    }

    #[test]
    fn bch_and_bsv_share_fork_id_zero_at_the_uahf_height() {
        for src in [Source::BitcoinCash, Source::BitcoinSv] {
            let cp = ChainParams::for_source(src);
            assert_eq!(
                cp.forkid_at(BCH_UAHF_HEIGHT - 1),
                None,
                "{src:?} pre-fork is Core"
            );
            assert_eq!(
                cp.forkid_at(BCH_UAHF_HEIGHT),
                Some(0),
                "{src:?} switches at the UAHF"
            );
            assert_eq!(cp.forkid_at(BCH_UAHF_HEIGHT + 1_000_000), Some(0));
        }
    }

    #[test]
    fn btg_uses_its_own_fork_id_at_its_own_height() {
        let cp = ChainParams::for_source(Source::BitcoinGold);
        assert_eq!(
            cp.forkid_at(BTG_FORK_HEIGHT - 1),
            None,
            "BTG pre-fork is Core"
        );
        assert_eq!(
            cp.forkid_at(BTG_FORK_HEIGHT),
            Some(79),
            "BTG switches at 491407 with fork id 79"
        );
    }
}
