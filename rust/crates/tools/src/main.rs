use clap::{Parser, Subcommand};
use tools::ae_lattice;
use tools::calibrate;
use tools::measure;
use tools::verify_corpus;

#[derive(Parser)]
#[command(name = "tools", about = "Biased-nonce offline tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Calibrate the per-cell overhead-law bias_loss: at each cell's
    /// --min-bias, find the smallest count recovering the success bar (100% of
    /// --trials by default, relaxable via --success-threshold) of planted bundles
    /// and invert the formula. Writes per-cell JSONL + a per-class summary.
    Calibrate(Box<calibrate::cli::CalibrateArgs>),
    /// Synthesise the pipeline-verification corpus (JSONL) into --out.
    VerifyCorpusGen(verify_corpus::cli::VerifyCorpusGenArgs),
    /// Measure the backfill core-hour timing table for one (curve, algo, reduction):
    /// full per-attempt time-to-fail per collapsed-frontier cell + per-job overhead
    ///. Resumable; parallel by default (a CONTENDED measurement) — use
    /// --jobs 1 on an idle fleet-down box (OPENBLAS_NUM_THREADS=1) for the floor.
    MeasureBackfillTiming(Box<measure::cli::MeasureArgs>),
    /// Artifact evaluation E2: run `bn ae-detect`'s per-key ladders through the production worker
    /// path, one child process per key (longest first), stopping each key at its first SUCCESS.
    AeLattice(Box<ae_lattice::AeLatticeArgs>),
    /// Artifact evaluation E3: per-key success rate of one scheduler cell on fresh synthetic keys.
    AeRung(Box<ae_lattice::AeRungArgs>),
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), Box<dyn std::error::Error>> = match cli.command {
        Command::Calibrate(args) => calibrate::run(&args).map_err(Into::into),
        Command::VerifyCorpusGen(args) => verify_corpus::run(&args).map_err(Into::into),
        Command::MeasureBackfillTiming(args) => measure::run(&args).map_err(Into::into),
        Command::AeLattice(args) => ae_lattice::run(&args).map_err(Into::into),
        Command::AeRung(args) => ae_lattice::rung::run_rung(&args)
            .map(|_| ())
            .map_err(Into::into),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
