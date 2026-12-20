use solana_message::compiled_instruction::CompiledInstruction;

const HEADER_LEN: usize = 2;
const OFFSETS_ENTRY_LEN: usize = 14;
const SIGNATURE_LEN: usize = 64;
const PUBKEY_LEN: usize = 32;
const CURRENT_INSTRUCTION: u16 = u16::MAX;

#[derive(Debug, thiserror::Error)]
pub enum PrecompileError {
    #[error(
        "ed25519 precompile instruction {instruction_index}: data too short ({len} bytes) for \
         the num_signatures/padding header"
    )]
    TruncatedHeader {
        instruction_index: usize,
        len: usize,
    },
    #[error(
        "ed25519 precompile instruction {instruction_index}: data too short ({len} bytes) for \
         {count} signature-offsets entries"
    )]
    TruncatedOffsetsTable {
        instruction_index: usize,
        count: usize,
        len: usize,
    },
    #[error(
        "ed25519 precompile instruction {instruction_index} entry {entry_index}: {field} \
         references instruction {referenced_instruction}, which doesn't exist in this transaction"
    )]
    ReferencedInstructionMissing {
        instruction_index: usize,
        entry_index: usize,
        field: &'static str,
        referenced_instruction: usize,
    },
    #[error(
        "ed25519 precompile instruction {instruction_index} entry {entry_index}: {field} \
         offset/length falls outside instruction {referenced_instruction}'s {data_len}-byte data"
    )]
    OffsetOutOfRange {
        instruction_index: usize,
        entry_index: usize,
        field: &'static str,
        referenced_instruction: usize,
        data_len: usize,
    },
}

#[derive(Debug)]
pub struct PrecompileEntry {
    pub instruction_index: usize,
    pub pubkey: [u8; 32],
    pub r_enc: [u8; 32],
    pub s_native: [u8; 32],
    pub message: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct PrecompileExtraction {
    pub entries: Vec<PrecompileEntry>,
    pub invalid: Vec<InvalidPrecompile>,
}

#[derive(Debug)]
pub struct InvalidPrecompile {
    pub instruction_index: usize,
    pub entry_index: Option<usize>,
    pub error: PrecompileError,
}

pub fn extract_entries(
    instructions: &[CompiledInstruction],
    ed25519_program_index: Option<usize>,
) -> PrecompileExtraction {
    let Some(ed25519_program_index) = ed25519_program_index else {
        return PrecompileExtraction::default();
    };
    let mut out = PrecompileExtraction::default();
    for (instruction_index, instruction) in instructions.iter().enumerate() {
        if instruction.program_id_index as usize != ed25519_program_index {
            continue;
        }
        parse_instruction(instruction_index, &instruction.data, instructions, &mut out);
    }
    out
}

fn parse_instruction(
    instruction_index: usize,
    data: &[u8],
    instructions: &[CompiledInstruction],
    out: &mut PrecompileExtraction,
) {
    if data.len() < HEADER_LEN {
        out.invalid.push(InvalidPrecompile {
            instruction_index,
            entry_index: None,
            error: PrecompileError::TruncatedHeader {
                instruction_index,
                len: data.len(),
            },
        });
        return;
    }
    let num_signatures = data[0] as usize;
    let table_len = num_signatures * OFFSETS_ENTRY_LEN;
    if data.len() < HEADER_LEN + table_len {
        out.invalid.push(InvalidPrecompile {
            instruction_index,
            entry_index: None,
            error: PrecompileError::TruncatedOffsetsTable {
                instruction_index,
                count: num_signatures,
                len: data.len(),
            },
        });
        return;
    }

    for entry_index in 0..num_signatures {
        match parse_entry(instruction_index, entry_index, data, instructions) {
            Ok(entry) => out.entries.push(entry),
            Err(error) => out.invalid.push(InvalidPrecompile {
                instruction_index,
                entry_index: Some(entry_index),
                error,
            }),
        }
    }
}

fn parse_entry(
    instruction_index: usize,
    entry_index: usize,
    data: &[u8],
    instructions: &[CompiledInstruction],
) -> Result<PrecompileEntry, PrecompileError> {
    let entry_start = HEADER_LEN + entry_index * OFFSETS_ENTRY_LEN;
    let entry = &data[entry_start..entry_start + OFFSETS_ENTRY_LEN];
    let read_u16 = |at: usize| u16::from_le_bytes([entry[at], entry[at + 1]]);

    let signature_offset = read_u16(0);
    let signature_instruction_index = read_u16(2);
    let public_key_offset = read_u16(4);
    let public_key_instruction_index = read_u16(6);
    let message_data_offset = read_u16(8);
    let message_data_size = read_u16(10);
    let message_instruction_index = read_u16(12);

    let signature = resolve(
        instruction_index,
        entry_index,
        "signature",
        signature_instruction_index,
        signature_offset,
        SIGNATURE_LEN as u16,
        data,
        instructions,
    )?;
    let pubkey = resolve(
        instruction_index,
        entry_index,
        "public_key",
        public_key_instruction_index,
        public_key_offset,
        PUBKEY_LEN as u16,
        data,
        instructions,
    )?;
    let message = resolve(
        instruction_index,
        entry_index,
        "message_data",
        message_instruction_index,
        message_data_offset,
        message_data_size,
        data,
        instructions,
    )?;

    Ok(PrecompileEntry {
        instruction_index,
        pubkey: pubkey
            .try_into()
            .expect("resolve() guarantees PUBKEY_LEN bytes"),
        r_enc: signature[..32]
            .try_into()
            .expect("resolve() guarantees SIGNATURE_LEN bytes"),
        s_native: signature[32..]
            .try_into()
            .expect("resolve() guarantees SIGNATURE_LEN bytes"),
        message: message.to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve<'a>(
    instruction_index: usize,
    entry_index: usize,
    field: &'static str,
    referenced_instruction: u16,
    offset: u16,
    len: u16,
    own_data: &'a [u8],
    instructions: &'a [CompiledInstruction],
) -> Result<&'a [u8], PrecompileError> {
    let data = if referenced_instruction == CURRENT_INSTRUCTION {
        own_data
    } else {
        instructions
            .get(referenced_instruction as usize)
            .map(|ix| ix.data.as_slice())
            .ok_or(PrecompileError::ReferencedInstructionMissing {
                instruction_index,
                entry_index,
                field,
                referenced_instruction: referenced_instruction as usize,
            })?
    };
    let start = offset as usize;
    let end = start + len as usize;
    data.get(start..end).ok_or_else(|| {
        let referenced_instruction = if referenced_instruction == CURRENT_INSTRUCTION {
            instruction_index
        } else {
            referenced_instruction as usize
        };
        PrecompileError::OffsetOutOfRange {
            instruction_index,
            entry_index,
            field,
            referenced_instruction,
            data_len: data.len(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_message::compiled_instruction::CompiledInstruction;

    fn instruction(data: Vec<u8>) -> CompiledInstruction {
        CompiledInstruction {
            program_id_index: 0,
            accounts: vec![],
            data,
        }
    }

    fn build_offsets_table(
        signature_instruction_index: u16,
        public_key_instruction_index: u16,
        message_instruction_index: u16,
        message_data_offset: u16,
        message_data_size: u16,
    ) -> Vec<u8> {
        const DATA_START: u16 = HEADER_LEN as u16 + OFFSETS_ENTRY_LEN as u16;
        let public_key_offset = DATA_START;
        let signature_offset = public_key_offset + PUBKEY_LEN as u16;

        let mut data = vec![1u8, 0u8];
        data.extend_from_slice(&signature_offset.to_le_bytes());
        data.extend_from_slice(&signature_instruction_index.to_le_bytes());
        data.extend_from_slice(&public_key_offset.to_le_bytes());
        data.extend_from_slice(&public_key_instruction_index.to_le_bytes());
        data.extend_from_slice(&message_data_offset.to_le_bytes());
        data.extend_from_slice(&message_data_size.to_le_bytes());
        data.extend_from_slice(&message_instruction_index.to_le_bytes());
        data.extend_from_slice(&[0u8; PUBKEY_LEN]);
        data.extend_from_slice(&[0u8; SIGNATURE_LEN]);
        data
    }

    fn ix_pid(program_id_index: u8, data: Vec<u8>) -> CompiledInstruction {
        CompiledInstruction {
            program_id_index,
            accounts: vec![],
            data,
        }
    }

    fn hx(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn offsets_entry(
        signature_offset: u16,
        signature_instruction_index: u16,
        public_key_offset: u16,
        public_key_instruction_index: u16,
        message_data_offset: u16,
        message_data_size: u16,
        message_instruction_index: u16,
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(OFFSETS_ENTRY_LEN);
        for field in [
            signature_offset,
            signature_instruction_index,
            public_key_offset,
            public_key_instruction_index,
            message_data_offset,
            message_data_size,
            message_instruction_index,
        ] {
            v.extend_from_slice(&field.to_le_bytes());
        }
        v
    }

    #[test]
    fn no_ed25519_program_in_message_yields_no_entries() {
        let instructions = vec![instruction(vec![1u8, 0u8])];
        let out = extract_entries(&instructions, None);
        assert!(out.entries.is_empty() && out.invalid.is_empty());
    }

    #[test]
    fn valid_self_contained_entry_resolves() {
        let data = build_offsets_table(
            CURRENT_INSTRUCTION,
            CURRENT_INSTRUCTION,
            CURRENT_INSTRUCTION,
            HEADER_LEN as u16 + OFFSETS_ENTRY_LEN as u16,
            PUBKEY_LEN as u16,
        );
        let out = extract_entries(&[instruction(data)], Some(0));
        assert_eq!(out.entries.len(), 1);
        assert!(out.invalid.is_empty());
    }

    #[test]
    fn valid_cross_instruction_reference_resolves() {
        let mut data1 = Vec::new();
        data1.extend_from_slice(&[0xAAu8; PUBKEY_LEN]);
        data1.extend_from_slice(&[0xBBu8; SIGNATURE_LEN]);
        data1.extend_from_slice(&[0xCCu8; 16]);
        let ed25519 = ix_pid(0, {
            let mut d = vec![1u8, 0u8];
            d.extend_from_slice(&offsets_entry(
                PUBKEY_LEN as u16,
                1,
                0,
                1,
                (PUBKEY_LEN + SIGNATURE_LEN) as u16,
                16,
                1,
            ));
            d
        });
        let out = extract_entries(&[ed25519, ix_pid(1, data1)], Some(0));
        assert_eq!(out.entries.len(), 1);
        assert!(out.invalid.is_empty());
        assert_eq!(out.entries[0].pubkey, [0xAAu8; 32]);
        assert_eq!(out.entries[0].message, vec![0xCCu8; 16]);
    }

    #[test]
    fn truncated_header_is_recorded_invalid_not_fatal() {
        let out = extract_entries(&[instruction(vec![1u8])], Some(0));
        assert!(out.entries.is_empty());
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].entry_index, None);
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::TruncatedHeader { .. }
        ));
    }

    #[test]
    fn truncated_offsets_table_is_recorded_invalid_not_fatal() {
        let mut data = vec![2u8, 0u8];
        data.extend_from_slice(&[0u8; OFFSETS_ENTRY_LEN]);
        let out = extract_entries(&[instruction(data)], Some(0));
        assert!(out.entries.is_empty());
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].entry_index, None);
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::TruncatedOffsetsTable { .. }
        ));
    }

    #[test]
    fn entry_referencing_missing_instruction_is_skipped_not_fatal() {
        let data = build_offsets_table(CURRENT_INSTRUCTION, CURRENT_INSTRUCTION, 99, 0, 0);
        let out = extract_entries(&[instruction(data)], Some(0));
        assert!(out.entries.is_empty());
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].entry_index, Some(0));
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::ReferencedInstructionMissing {
                referenced_instruction: 99,
                ..
            }
        ));
    }

    #[test]
    fn entry_with_out_of_range_offset_is_skipped_not_fatal() {
        let data = build_offsets_table(
            CURRENT_INSTRUCTION,
            CURRENT_INSTRUCTION,
            CURRENT_INSTRUCTION,
            1000,
            10,
        );
        let out = extract_entries(&[instruction(data)], Some(0));
        assert!(out.entries.is_empty());
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].entry_index, Some(0));
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::OffsetOutOfRange { .. }
        ));
    }

    #[test]
    fn later_bad_entry_does_not_discard_earlier_valid_entry() {
        const INLINE_START: u16 = HEADER_LEN as u16 + 2 * OFFSETS_ENTRY_LEN as u16;
        let pk_off = INLINE_START;
        let sig_off = pk_off + PUBKEY_LEN as u16;
        let msg_off = sig_off + SIGNATURE_LEN as u16;
        let mut data = vec![2u8, 0u8];
        data.extend_from_slice(&offsets_entry(
            sig_off,
            CURRENT_INSTRUCTION,
            pk_off,
            CURRENT_INSTRUCTION,
            msg_off,
            16,
            CURRENT_INSTRUCTION,
        ));
        data.extend_from_slice(&offsets_entry(
            sig_off,
            CURRENT_INSTRUCTION,
            pk_off,
            CURRENT_INSTRUCTION,
            0,
            0,
            99,
        ));
        data.extend_from_slice(&[0u8; PUBKEY_LEN + SIGNATURE_LEN + 16]);

        let out = extract_entries(&[instruction(data)], Some(0));
        assert_eq!(out.entries.len(), 1, "the resolvable earlier entry is kept");
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].entry_index, Some(1));
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::ReferencedInstructionMissing { .. }
        ));
    }

    #[test]
    fn simd0159_self_referencing_precompile_is_skipped_not_fatal() {
        let instructions = vec![
            ix_pid(7, hx("02000000513a600000000000")),
            ix_pid(8, hx("0218e40300")),
            ix_pid(8, hx("030000000000000000")),
            ix_pid(9, hx("01001000030050000300720031000300")),
            ix_pid(10, hx("daedaaf5278fa62197000000b9011a82f1a2c77188860c4c8636eb92be7ad4173b339e0554573fac6ea864f1318f5f8a0f0bf3d5fda9e7f6a869f85ed705a7ba45e049984cc2601e3256ea98b64f990380efc1f480c5615af3fb673d42287e993da9fbc3506b6e41dfa32950820c2e6c310075d3c793306eaed7203706000101060000000400ef3dd39803000000010d7ec698030000000216c2d5980300000004f8ff")),
            ix_pid(10, hx("4b2377f7bf128b020000001e74830d00000000")),
        ];
        let out = extract_entries(&instructions, Some(9));
        assert!(
            out.entries.is_empty(),
            "a failed (consensus-rejected) precompile must yield no signature"
        );
        assert_eq!(out.invalid.len(), 1);
        assert_eq!(out.invalid[0].instruction_index, 3);
        assert_eq!(out.invalid[0].entry_index, Some(0));
        assert!(matches!(
            out.invalid[0].error,
            PrecompileError::OffsetOutOfRange {
                referenced_instruction: 3,
                data_len: 16,
                ..
            }
        ));
    }
}
