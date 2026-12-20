use std::path::PathBuf;

use clap::Args;

use super::error::VerifyCorpusError;

#[derive(Args, Debug)]
pub struct VerifyCorpusGenArgs {
    /// Output directory. JSONL files land directly under this dir;
    /// existing files with the same names are overwritten.
    #[arg(long)]
    pub out: PathBuf,
    /// PRNG seed. Pinning this gives a bit-identical corpus across
    /// runs, which is what `pixi run verify-corpus-check` asserts.
    #[arg(long, default_value_t = 0)]
    pub seed: u64,
}

pub struct ResolvedConfig {
    pub out_dir: PathBuf,
    pub seed: u64,
}

pub fn resolve(args: &VerifyCorpusGenArgs) -> Result<ResolvedConfig, VerifyCorpusError> {
    if args.out.as_os_str().is_empty() {
        return Err(VerifyCorpusError::InvalidArgs(
            "--out is required".to_string(),
        ));
    }
    Ok(ResolvedConfig {
        out_dir: args.out.clone(),
        seed: args.seed,
    })
}
