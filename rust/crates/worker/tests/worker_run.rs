use std::time::Duration;

use curve_ops::Curve;
use hnp::{BiasPosition, BiasType, NonceBias};
use lapin::options::{BasicGetOptions, BasicPublishOptions, QueueDeclareOptions};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Connection, ConnectionProperties};
use num_bigint::BigUint;
use prost::Message;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use biased_nonces_schemas::biased_nonces::v1 as pb;
use testcontainers_modules::rabbitmq::RabbitMq;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

use tools::synth::{
    synth_ecdsa_bundle, synth_ecdsa_offset_bundle, synth_ecdsa_offset_common_bundle,
    synth_schnorr_offset_bundle, synth_schnorr_offset_common_bundle, EcdsaBundle, SchnorrBundle,
};
use worker::metrics::{InvalidReasonLabel, Metrics};
use worker::run::{
    consume_once, declare_and_consume, ConsumeOutcome, RoundRobin, RESULT_BASE, SCHEDULED_BASE,
};

fn embed_ecdsa(curve: Curve, bundle: &EcdsaBundle) -> Vec<pb::EmbeddedSig> {
    bundle
        .samples
        .iter()
        .map(|s| pb::EmbeddedSig {
            r: curve.encode_field_be(&s.r).into(),
            s: curve.encode_field_be(&s.s).into(),
            msg_hash: curve.encode_field_be(&s.h).into(),
        })
        .collect()
}

fn embed_schnorr(curve: Curve, bundle: &SchnorrBundle) -> Vec<pb::EmbeddedSig> {
    bundle
        .samples
        .iter()
        .map(|s| pb::EmbeddedSig {
            r: curve.encode_field_be(&s.r).into(),
            s: curve.encode_field_be(&s.s).into(),
            msg_hash: curve.encode_field_be(&s.h).into(),
        })
        .collect()
}

fn one_job_batch(job: &pb::AttackJob) -> Vec<u8> {
    pb::AttackJobBatch {
        jobs: vec![job.clone()],
    }
    .encode_to_vec()
}

fn first_result(data: &[u8]) -> pb::AttackJobResult {
    let batch = pb::AttackJobResultBatch::decode(data).expect("decode AttackJobResultBatch");
    assert_eq!(
        batch.results.len(),
        1,
        "expected one result in the batch, got {}",
        batch.results.len()
    );
    batch.results.into_iter().next().unwrap()
}

fn winning_param() -> pb::AttackParam {
    pb::AttackParam {
        bias_type: pb::BiasType::Zero as i32,
        bias_position: 1,
        bias_size: 200,
        signature_count: 4,
        normalized: false,
        reduction: "flatter".into(),
        reduction_params: "{}".into(),
        eliminate_alpha: true,
        centering: true,
        reconcile_orientation: false,
        window_offsets: vec![0],
        window_ingest_offsets: vec![0],
    }
}

fn decoy_param() -> pb::AttackParam {
    pb::AttackParam {
        bias_type: pb::BiasType::Common as i32,
        bias_position: 2,
        bias_size: 160,
        signature_count: 4,
        normalized: false,
        reduction: "flatter".into(),
        reduction_params: "{}".into(),
        eliminate_alpha: false,
        centering: false,
        reconcile_orientation: false,
        window_offsets: vec![0],
        window_ingest_offsets: vec![0],
    }
}

#[tokio::test]
async fn job_is_consumed_and_recovers_planted_key() {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
    let pubkey = curve.sec1_compress(&bundle.pubkey);

    let mq = RabbitMq::default().start().await.unwrap();
    let amqp_url = format!(
        "amqp://127.0.0.1:{}/%2f",
        mq.get_host_port_ipv4(5672).await.unwrap()
    );
    let conn = Connection::connect(&amqp_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = conn.create_channel().await.unwrap();
    let mut consumer = declare_and_consume(&channel, 1, 1, 0).await.unwrap();
    let mut result_shards = RoundRobin::new(RESULT_BASE, 1, 0);

    let job = pb::AttackJob {
        job_id: "e2e-1".into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param(), decoy_param()],
        source: "test".into(),
        signatures: embed_ecdsa(curve, &bundle),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&job),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();

    let metrics = Metrics::new("attack-worker", "test", "host");
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "a delivery should have been consumed"
    );

    let msg = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap()
        .expect("an AttackJobResult on attack.result");
    let result = first_result(&msg.data);
    assert_eq!(result.job_id, "e2e-1");
    assert_eq!(
        result.attempts.len(),
        1,
        "the worker stops at the first SUCCESS; the decoy param must not run"
    );
    let attempt = &result.attempts[0];
    assert_eq!(
        attempt.outcome,
        pb::Outcome::Success as i32,
        "expected SUCCESS"
    );
    assert_eq!(
        attempt.bias_type,
        pb::BiasType::Zero as i32,
        "winning bias_type"
    );
    assert_eq!(attempt.bias_position, 1, "winning bias_position (prefix)");
    assert_eq!(attempt.bias_size, 200, "winning bias_size");
    assert_eq!(attempt.signature_count, 4, "winning signature_count");
    match &attempt.payload {
        Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
            assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            );
        }
        other => panic!("expected recovered key, got {other:?}"),
    }
    assert_eq!(
        result.recovery_signatures.len(),
        bundle.samples.len(),
        "a SUCCESS records one ref per reduced signature",
    );
    let fw = curve.field_bytes();
    for (sig_ref, sample) in result.recovery_signatures.iter().zip(&bundle.samples) {
        assert_eq!(sig_ref.r.len(), fw, "r is field-width big-endian");
        assert_eq!(
            sig_ref.msg_hash.len(),
            fw,
            "msg_hash is field-width big-endian"
        );
        assert_eq!(BigUint::from_bytes_be(&sig_ref.r), sample.r, "r identity");
        assert_eq!(
            BigUint::from_bytes_be(&sig_ref.msg_hash),
            sample.h,
            "msg_hash identity"
        );
    }
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();

    let invalid = pb::AttackJob {
        job_id: "invalid".into(),
        pubkey: Vec::new().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param()],
        source: "test".into(),
        signatures: embed_ecdsa(curve, &bundle),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&invalid),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "the invalid delivery should have been consumed"
    );
    let none = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap();
    assert!(none.is_none(), "an invalid job must not produce a result");
    assert_eq!(
        metrics
            .invalid_job_dropped
            .get_or_create(&InvalidReasonLabel {
                reason: "empty_pubkey".into()
            })
            .get(),
        1,
        "the empty-pubkey job must be counted as an invalid drop"
    );

    let empty_sigs = pb::AttackJob {
        job_id: "empty-sigs".into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param()],
        source: "test".into(),
        signatures: Vec::new(),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&empty_sigs),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "the empty-signatures delivery should have been consumed"
    );
    let none = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap();
    assert!(
        none.is_none(),
        "an empty-signatures job must not produce a result"
    );
    assert_eq!(
        metrics
            .invalid_job_dropped
            .get_or_create(&InvalidReasonLabel {
                reason: "empty_signatures".into()
            })
            .get(),
        1,
        "the empty-signatures job must be counted as an invalid drop"
    );

    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &[0x0e_u8],
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "the undecodable delivery should have been consumed"
    );
    let none = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap();
    assert!(
        none.is_none(),
        "an undecodable job must not produce a result"
    );
    assert_eq!(
        metrics.undecodable_dropped.get(),
        1,
        "the undecodable job must be counted as an undecodable drop"
    );
}

#[tokio::test]
async fn batch_of_two_jobs_yields_two_results_in_one_message() {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
    let pubkey = curve.sec1_compress(&bundle.pubkey);

    let mq = RabbitMq::default().start().await.unwrap();
    let amqp_url = format!(
        "amqp://127.0.0.1:{}/%2f",
        mq.get_host_port_ipv4(5672).await.unwrap()
    );
    let conn = Connection::connect(&amqp_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = conn.create_channel().await.unwrap();
    let mut consumer = declare_and_consume(&channel, 1, 1, 0).await.unwrap();
    let mut result_shards = RoundRobin::new(RESULT_BASE, 1, 0);

    let make = |id: &str| pb::AttackJob {
        job_id: id.as_bytes().to_vec().into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param()],
        source: "test".into(),
        signatures: embed_ecdsa(curve, &bundle),
    };
    let batch = pb::AttackJobBatch {
        jobs: vec![make("k2-a"), make("k2-b")],
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &batch.encode_to_vec(),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();

    let metrics = Metrics::new("attack-worker", "test", "host");
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(outcome, ConsumeOutcome::Handled);

    let msg = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap()
        .expect("one AttackJobResultBatch on attack.result for the 2-job delivery");
    let result_batch = pb::AttackJobResultBatch::decode(&msg.data[..]).unwrap();
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();
    assert_eq!(
        result_batch.results.len(),
        2,
        "one result per bundled job, both in one message"
    );
    let mut ids: Vec<&str> = result_batch
        .results
        .iter()
        .map(|r| std::str::from_utf8(&r.job_id).expect("job_id is ascii"))
        .collect();
    ids.sort();
    assert_eq!(ids, vec!["k2-a", "k2-b"]);
    for r in &result_batch.results {
        assert_eq!(
            r.attempts.len(),
            1,
            "each job recovers on its winning param"
        );
        assert_eq!(r.attempts[0].outcome, pb::Outcome::Success as i32);
    }
    assert!(
        channel
            .basic_get(RESULT_BASE, BasicGetOptions::default())
            .await
            .unwrap()
            .is_none(),
        "the K results must ride in ONE message, not one per job"
    );
}

#[tokio::test]
async fn consumes_only_its_owned_feed_shard_at_n2() {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
    let pubkey = curve.sec1_compress(&bundle.pubkey);

    let mq = RabbitMq::default().start().await.unwrap();
    let amqp_url = format!(
        "amqp://127.0.0.1:{}/%2f",
        mq.get_host_port_ipv4(5672).await.unwrap()
    );
    let conn = Connection::connect(&amqp_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = conn.create_channel().await.unwrap();

    let owned = 0u16;
    let mut consumer = declare_and_consume(&channel, 1, 2, owned).await.unwrap();
    let mut result_shards = RoundRobin::new(RESULT_BASE, 2, 0);
    channel
        .queue_declare(
            "attack.scheduled.1",
            QueueDeclareOptions {
                durable: true,
                ..Default::default()
            },
            FieldTable::default(),
        )
        .await
        .unwrap();

    let make_job = |job_id: &str| pb::AttackJob {
        job_id: job_id.as_bytes().to_vec().into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param()],
        source: "test".into(),
        signatures: embed_ecdsa(curve, &bundle),
    };
    for (queue, job_id) in [
        ("attack.scheduled", "owned"),
        ("attack.scheduled.1", "unowned"),
    ] {
        channel
            .basic_publish(
                "",
                queue,
                BasicPublishOptions::default(),
                &one_job_batch(&make_job(job_id)),
                BasicProperties::default(),
            )
            .await
            .unwrap()
            .await
            .unwrap();
    }

    let metrics = Metrics::new("attack-worker", "test", "host");
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "the owned shard's job must drain"
    );

    let msg = channel
        .basic_get("attack.result", BasicGetOptions::default())
        .await
        .unwrap()
        .expect("owned job's result on attack.result");
    assert_eq!(first_result(&msg.data).job_id, "owned");
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();

    let stranded = channel
        .basic_get("attack.scheduled.1", BasicGetOptions::default())
        .await
        .unwrap()
        .expect("the un-owned shard's job must remain on attack.scheduled.1");
    assert_eq!(
        pb::AttackJobBatch::decode(&stranded.data[..])
            .unwrap()
            .jobs
            .into_iter()
            .next()
            .unwrap()
            .job_id,
        "unowned",
        "the worker must NOT consume a shard it does not own"
    );
    stranded
        .ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn dispatch_timeout_attributes_error_acks_and_signals_exit() {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
    let pubkey = curve.sec1_compress(&bundle.pubkey);

    let mq = RabbitMq::default().start().await.unwrap();
    let amqp_url = format!(
        "amqp://127.0.0.1:{}/%2f",
        mq.get_host_port_ipv4(5672).await.unwrap()
    );
    let conn = Connection::connect(&amqp_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = conn.create_channel().await.unwrap();
    let mut consumer = declare_and_consume(&channel, 1, 1, 0).await.unwrap();
    let mut result_shards = RoundRobin::new(RESULT_BASE, 1, 0);

    let job = pb::AttackJob {
        job_id: "timeout-1".into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![winning_param(), decoy_param()],
        source: "test".into(),
        signatures: embed_ecdsa(curve, &bundle),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&job),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();

    let metrics = Metrics::new("attack-worker", "test", "host");
    let outcome = consume_once(
        &mut consumer,
        &channel,
        &mut result_shards,
        Duration::from_millis(10),
        Duration::from_nanos(1),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::DispatchTimedOut,
        "an overrun dispatch must report DispatchTimedOut so run() exits the process"
    );

    let msg = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap()
        .expect("an attributed AttackJobResult on attack.result after a timeout");
    let result = first_result(&msg.data);
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();
    assert_eq!(result.job_id, "timeout-1");
    assert_eq!(
        result.attempts.len(),
        2,
        "the timeout result echoes one error attempt per bundled param"
    );
    for attempt in &result.attempts {
        assert_eq!(
            attempt.outcome,
            pb::Outcome::Error as i32,
            "every attempt of a timed-out job must be OUTCOME_ERROR"
        );
        match &attempt.payload {
            Some(pb::attempt_result::Payload::ErrorMessage(m)) => assert!(
                m.contains("dispatch timed out"),
                "the error must name the dispatch timeout, got {m:?}"
            ),
            other => panic!("expected an error message, got {other:?}"),
        }
    }
    let extra = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap();
    assert!(
        extra.is_none(),
        "the timeout path must publish exactly one result"
    );

    drop(consumer);
    channel.close(200, "test done").await.unwrap();
    let probe = conn.create_channel().await.unwrap();
    let mut ready = u32::MAX;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let q = probe
            .queue_declare(
                SCHEDULED_BASE,
                QueueDeclareOptions {
                    passive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .unwrap();
        ready = q.message_count();
        if ready > 0 {
            break;
        }
    }
    assert_eq!(
        ready, 0,
        "the timed-out scheduled delivery must be acked (not requeued): queue must stay empty"
    );
}

#[test]
fn dispatch_timed_out_is_the_error_signal() {
    assert_ne!(ConsumeOutcome::DispatchTimedOut, ConsumeOutcome::Handled);
    assert_ne!(
        ConsumeOutcome::DispatchTimedOut,
        ConsumeOutcome::StreamEnded
    );
}

#[tokio::test]
async fn offset_jobs_recover_planted_keys() {
    let mq = RabbitMq::default().start().await.unwrap();
    let amqp_url = format!(
        "amqp://127.0.0.1:{}/%2f",
        mq.get_host_port_ipv4(5672).await.unwrap()
    );
    let conn = Connection::connect(&amqp_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = conn.create_channel().await.unwrap();
    let mut consumer = declare_and_consume(&channel, 1, 1, 0).await.unwrap();
    let mut result_shards = RoundRobin::new(RESULT_BASE, 1, 0);

    let metrics = Metrics::new("attack-worker", "test", "host");

    let curve = Curve::Secp256k1;
    let offset = 64u32;
    let bias_size = 128u32;
    let count = 6usize;

    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let zero = synth_ecdsa_offset_bundle(curve, offset, bias_size, count, &mut rng).unwrap();
    let common =
        synth_ecdsa_offset_common_bundle(curve, offset, bias_size, count, &mut rng).unwrap();

    for (bias_type_code, bundle, job_id) in [
        (1i32, &zero, "offset-zero"),
        (2i32, &common, "offset-common"),
    ] {
        let result = recover_offset_job(
            &channel,
            &mut consumer,
            &mut result_shards,
            &metrics,
            curve,
            bundle,
            bias_type_code,
            offset,
            bias_size,
            job_id,
        )
        .await;

        assert_eq!(result.job_id, job_id);
        assert_eq!(result.attempts.len(), 1, "{job_id}: one attempt");
        let attempt = &result.attempts[0];
        assert_eq!(
            attempt.bias_position, 1064,
            "{job_id}: offset param must echo 1000 + offset 64"
        );
        assert_eq!(
            attempt.bias_type, bias_type_code,
            "{job_id}: bias_type echoed"
        );
        assert_eq!(
            attempt.outcome,
            pb::Outcome::Success as i32,
            "{job_id}: the planted offset key must be recovered"
        );
        match &attempt.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice(),
                    "{job_id}: recovered key matches the plant"
                );
            }
            other => panic!("{job_id}: expected recovered key, got {other:?}"),
        }
    }

    let zero_s = synth_schnorr_offset_bundle(curve, offset, bias_size, count, &mut rng).unwrap();
    let common_s =
        synth_schnorr_offset_common_bundle(curve, offset, bias_size, count, &mut rng).unwrap();
    for (bias_type_code, bundle, job_id) in [
        (1i32, &zero_s, "schnorr-offset-zero"),
        (2i32, &common_s, "schnorr-offset-common"),
    ] {
        let result = recover_schnorr_offset_job(
            &channel,
            &mut consumer,
            &mut result_shards,
            &metrics,
            curve,
            bundle,
            bias_type_code,
            offset,
            bias_size,
            job_id,
        )
        .await;

        assert_eq!(result.job_id, job_id);
        assert_eq!(result.attempts.len(), 1, "{job_id}: one attempt");
        let attempt = &result.attempts[0];
        assert_eq!(
            attempt.bias_position, 1064,
            "{job_id}: offset param must echo 1000 + offset 64"
        );
        assert_eq!(
            attempt.bias_type, bias_type_code,
            "{job_id}: bias_type echoed"
        );
        assert_eq!(
            attempt.outcome,
            pb::Outcome::Success as i32,
            "{job_id}: the planted Schnorr offset key must be recovered"
        );
        match &attempt.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice(),
                    "{job_id}: recovered key matches the plant"
                );
            }
            other => panic!("{job_id}: expected recovered key, got {other:?}"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn recover_offset_job(
    channel: &lapin::Channel,
    consumer: &mut lapin::Consumer,
    result_shards: &mut RoundRobin,
    metrics: &std::sync::Arc<Metrics>,
    curve: Curve,
    bundle: &EcdsaBundle,
    bias_type_code: i32,
    offset: u32,
    bias_size: u32,
    job_id: &str,
) -> pb::AttackJobResult {
    let bias_position = hnp::POSITION_OFFSET_BASE as i32 + offset as i32;
    let signature_count = bundle.samples.len() as i32;
    let pubkey = curve.sec1_compress(&bundle.pubkey);
    let job = pb::AttackJob {
        job_id: job_id.as_bytes().to_vec().into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        params: vec![pb::AttackParam {
            bias_type: bias_type_code,
            bias_position,
            bias_size: bias_size as i32,
            signature_count,
            normalized: false,
            reduction: "flatter".into(),
            reduction_params: "{}".into(),
            eliminate_alpha: false,
            centering: false,
            reconcile_orientation: false,
            window_offsets: vec![0],
            window_ingest_offsets: vec![0],
        }],
        source: "test".into(),
        signatures: embed_ecdsa(curve, bundle),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&job),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();

    let outcome = consume_once(
        consumer,
        channel,
        result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "{job_id}: a delivery should have been consumed"
    );

    let msg = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{job_id}: an AttackJobResult on attack.result"));
    let result = first_result(&msg.data);
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();

    result
}

#[allow(clippy::too_many_arguments)]
async fn recover_schnorr_offset_job(
    channel: &lapin::Channel,
    consumer: &mut lapin::Consumer,
    result_shards: &mut RoundRobin,
    metrics: &std::sync::Arc<Metrics>,
    curve: Curve,
    bundle: &SchnorrBundle,
    bias_type_code: i32,
    offset: u32,
    bias_size: u32,
    job_id: &str,
) -> pb::AttackJobResult {
    let bias_position = hnp::POSITION_OFFSET_BASE as i32 + offset as i32;
    let signature_count = bundle.samples.len() as i32;
    let pubkey = curve.encode_field_be(&bundle.pubkey_x);
    let job = pb::AttackJob {
        job_id: job_id.as_bytes().to_vec().into(),
        pubkey: pubkey.clone().into(),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Schnorr as i32,
        params: vec![pb::AttackParam {
            bias_type: bias_type_code,
            bias_position,
            bias_size: bias_size as i32,
            signature_count,
            normalized: false,
            reduction: "flatter".into(),
            reduction_params: "{}".into(),
            eliminate_alpha: false,
            centering: false,
            reconcile_orientation: false,
            window_offsets: vec![0],
            window_ingest_offsets: vec![0],
        }],
        source: "test".into(),
        signatures: embed_schnorr(curve, bundle),
    };
    channel
        .basic_publish(
            "",
            SCHEDULED_BASE,
            BasicPublishOptions::default(),
            &one_job_batch(&job),
            BasicProperties::default(),
        )
        .await
        .unwrap()
        .await
        .unwrap();

    let outcome = consume_once(
        consumer,
        channel,
        result_shards,
        Duration::from_millis(10),
        Duration::from_secs(600),
        Some(metrics.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ConsumeOutcome::Handled,
        "{job_id}: a delivery should have been consumed"
    );

    let msg = channel
        .basic_get(RESULT_BASE, BasicGetOptions::default())
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{job_id}: an AttackJobResult on attack.result"));
    let result = first_result(&msg.data);
    msg.ack(lapin::options::BasicAckOptions::default())
        .await
        .unwrap();

    result
}
