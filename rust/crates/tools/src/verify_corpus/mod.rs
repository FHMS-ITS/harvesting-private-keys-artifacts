pub mod cases;
pub mod cli;
pub mod envelope;
pub mod error;
pub mod json;
pub mod writer;

use cli::VerifyCorpusGenArgs;
use error::VerifyCorpusError;

pub fn run(args: &VerifyCorpusGenArgs) -> Result<(), VerifyCorpusError> {
    let config = cli::resolve(args)?;
    std::fs::create_dir_all(&config.out_dir)
        .map_err(|e| VerifyCorpusError::Io(format!("create out dir: {e}")))?;

    let scenarios = cases::emit_all(config.seed)?;
    let files: Vec<writer::ScenarioFile<'_>> = scenarios.iter().map(|s| s.as_file()).collect();
    writer::write_jsonl(&config.out_dir, &files)?;
    Ok(())
}
