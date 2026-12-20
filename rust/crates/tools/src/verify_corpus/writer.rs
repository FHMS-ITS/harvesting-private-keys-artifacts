use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use biased_nonces_schemas::biased_nonces::v1 as pb;

use super::error::VerifyCorpusError;
use super::json::encode_case;

pub struct ScenarioFile<'a> {
    pub name: &'a str,
    pub cases: &'a [pb::VerifyCase],
}

pub fn write_jsonl(out_dir: &Path, files: &[ScenarioFile<'_>]) -> Result<(), VerifyCorpusError> {
    for file in files {
        let path = out_dir.join(format!("{}.jsonl", file.name));
        let f = File::create(&path)
            .map_err(|e| VerifyCorpusError::Io(format!("create {}: {e}", path.display())))?;
        let mut w = BufWriter::new(f);
        for case in file.cases {
            let line = encode_case(case)?;
            writeln!(w, "{line}")
                .map_err(|e| VerifyCorpusError::Io(format!("write {}: {e}", path.display())))?;
        }
        w.flush()
            .map_err(|e| VerifyCorpusError::Io(format!("flush {}: {e}", path.display())))?;
    }
    Ok(())
}
