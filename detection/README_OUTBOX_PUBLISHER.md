> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Outbox Publisher v0.1.0

Linux, Python standard library. Requires Alert Outbox and Alert Deduplicator v0.1.0. `publish_alerts.py` is the unchanged original publisher from Pipeline Handoff v0.1.0; this component reuses its atomic byte-write helper. It publishes only committed, exported queue payloads. No model calls are made.

## Isolated test

Run `python3 -m unittest -v test_outbox_publisher`. Create an existing separate exchange directory on the mounted VirtualBox share, e.g. `pipeline_exchange_test`. Verify it is mounted before running. Stop other publishers targeting this test exchange. Run twice:

```sh
python3 outbox_publisher.py --state live/outbox_test --exchange /media/sf_SOC-LAB/pipeline_exchange_test
```

Expected first run: one published snapshot; second: zero published, one already present. The SHA-256 filename matches the payload bytes. Existing matching files are retained unchanged. A missing or mismatched export or unexpected JSON file fails validation before transfer; rerun staging to recover missing exports. Existing mismatched inbox files are not intentionally overwritten. Database is opened read-only; the queue and original reports are retained.

## Limitations

One publisher per exchange, no concurrent staging during this one-shot test, and trusted local directories are assumed. The exchange must already exist, but the code does not verify its mount type: verify the VirtualBox share separately. Each file is atomically written via the original publisher helper and read back; an error after an earlier file was sent can leave a partially transferred queue, and rerunning retries missing files. This is not a transactional multi-file delivery or a worker acknowledgement. No retention, delivery receipt, concurrency coordination or continuous orchestration. A deleted inbox file can be republished. Keep test state and exchange separate from live data. The real Triage Worker uses content-addressed batches, but its AI processing is a separate step. Do not start it on the test exchange unless using a separate test state.

## Validation

10 unit tests passed using temporary local directories. Additional integration: the original six-detection report was staged, published and ingested by the unmodified worker, resulting in five cases. A second publication and ingestion produced zero new cases. No AI API was called. VirtualBox filesystem behavior must be tested on the actual lab.
