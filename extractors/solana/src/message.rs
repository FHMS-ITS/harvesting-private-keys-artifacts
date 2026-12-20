use solana_message::VersionedMessage;
use solana_signature::Signature;

const SIGNATURE_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("decode signature-count prefix: malformed short-vec")]
    ShortVecPrefix,
    #[error("transaction bytes truncated: {count} signatures need {expected} bytes, got {actual}")]
    TruncatedSignatures {
        expected: usize,
        actual: usize,
        count: usize,
    },
    #[error("decode message: {0}")]
    Message(#[from] bincode::Error),
    #[error(
        "message claims {num_required_signatures} required signer(s), but only \
         {signatures} signature(s) and {account_keys} account key(s) are present — \
         malformed or version-mismatched transaction"
    )]
    SignerCountExceedsAvailable {
        num_required_signatures: usize,
        signatures: usize,
        account_keys: usize,
    },
}

pub struct SplitTransaction<'a> {
    pub signatures: Vec<Signature>,
    pub message: VersionedMessage,
    pub message_bytes: &'a [u8],
}

pub fn split_transaction(raw: &[u8]) -> Result<SplitTransaction<'_>, MessageError> {
    let (sig_count, header_len) =
        solana_short_vec::decode_shortu16_len(raw).map_err(|_| MessageError::ShortVecPrefix)?;
    let sig_block_len = sig_count * SIGNATURE_LEN;
    let message_start = header_len + sig_block_len;
    if raw.len() < message_start {
        return Err(MessageError::TruncatedSignatures {
            expected: message_start,
            actual: raw.len(),
            count: sig_count,
        });
    }

    let signatures = raw[header_len..message_start]
        .chunks_exact(SIGNATURE_LEN)
        .map(Signature::try_from)
        .collect::<Result<Vec<_>, _>>()
        .expect(
            "chunks_exact(SIGNATURE_LEN) always yields exactly-64-byte slices, \
             which Signature::try_from always accepts",
        );

    let message_bytes = &raw[message_start..];
    let message: VersionedMessage = bincode::deserialize(message_bytes)?;

    let num_required_signatures = message.header().num_required_signatures as usize;
    let static_account_keys = message.static_account_keys();
    if num_required_signatures > signatures.len()
        || num_required_signatures > static_account_keys.len()
    {
        return Err(MessageError::SignerCountExceedsAvailable {
            num_required_signatures,
            signatures: signatures.len(),
            account_keys: static_account_keys.len(),
        });
    }

    Ok(SplitTransaction {
        signatures,
        message,
        message_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use solana_message::{legacy::Message, MessageHeader};
    use solana_pubkey::Pubkey;

    fn build_signed_legacy_tx(signing_key: &SigningKey) -> Vec<u8> {
        let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![signer_pubkey, Pubkey::new_from_array([7u8; 32])],
            recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
            instructions: vec![],
        };
        let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
        let sig = signing_key.sign(&message_bytes);

        let mut raw = Vec::new();
        raw.push(1u8);
        raw.extend_from_slice(&sig.to_bytes());
        raw.extend_from_slice(&message_bytes);
        raw
    }

    #[test]
    fn splits_signature_block_from_message_bytes() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let raw = build_signed_legacy_tx(&signing_key);

        let split = split_transaction(&raw).expect("split");

        assert_eq!(split.signatures.len(), 1);
        assert_eq!(split.message.header().num_required_signatures, 1);
        assert_eq!(split.message.static_account_keys().len(), 2);
        assert_eq!(
            split.message_bytes,
            bincode::serialize(&split.message).unwrap().as_slice()
        );
    }
}
