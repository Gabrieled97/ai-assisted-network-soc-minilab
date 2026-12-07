# SOC System Doctor v0.1.0

Read-only diagnostic companion to AI-Assisted Network SOC MiniLab v1.0. It is not a monitoring agent and does not replace the original offline Detection Engine `run.py doctor` command. It uses Python standard-library modules only and prints results to the terminal. It does not start capture, Ollama inference, the worker, or the supervisor, and does not install or repair anything.

## Run the tests

From the directory containing the script and tests:

```sh
python -B -m unittest -v
```

On Ubuntu use `python3` if needed. The tests use temporary synthetic files and mock operating-system and Ollama responses; they are not a live-system test.

## Ubuntu example

```bash
cd ~/ai-assisted-network-soc-minilab
python3 -B tools/system_doctor.py --project detection --raw-dir detection/data/raw --exchange /media/sf_SOC-LAB/pipeline_exchange --interface enp0s3
```

Checks component presence, configuration readability, TShark/Dumpcap/Mergecap version commands, interface enumeration, SSH log access, mounted read/write VirtualBox share, permission indicators, NTP status, free disk space, optional offline capture inventory, and optional inbox SHA-256/basic schema.

Defaults: `--interface enp0s3`, `--auth-log /var/log/auth.log`, `--mount /media/sf_SOC-LAB`, `--reserve-gib 2`. The state path is used for a free-space check on Ubuntu, not a full state-directory audit. Permission checks do not attempt a write or capture.

## Windows example

```powershell
Set-Location C:\ai-assisted-network-soc-minilab
python -B tools\system_doctor.py --project triage --exchange C:\SOC-LAB\pipeline_exchange --dashboard dashboard
```

Checks component presence, Ollama CLI/API version, installed local-model metadata and full digest if returned, loopback listener binding, disk free space, optional dashboard files, inbox SHA-256/basic schema, and optional case archive structure. The archive audit checks saved prompt and batch hashes against the ready marker, batch index membership, case identifiers, JSON readability, and attempt artifact availability for successful analysis. It does not re-run AI evaluations. It warns for cases whose status is not `checks_passed`.

`--model` defaults to `qwen3:4b-instruct`. Ollama must already be running. No model is downloaded or loaded for inference. `--expect-payloads` and `--expect-cases` are optional exact counts for the known E2E dataset; omit these counts for normal use. Omit optional state/exchange/dashboard/raw paths if the corresponding audit is not needed. An empty inbox or case directory is a warning, not a statement that threats are absent.

## Results and limitations

- PASS: selected check passed (exit 0 if all checks pass).
- WARNING: condition to review (exit 1 if there are warnings but no failures). An isolated VM without NTP synchronization is expected to warn.
- FAIL: check failed or a required condition is absent (exit 2).

Run when the pipeline is stopped or quiescent to avoid inconsistent snapshots of actively written artifacts. The doctor does not prove complete capture coverage, clock alignment between hosts, end-to-end availability, model quality, correct evidence semantics, or cryptographic source authenticity. Hash references are not signed. Disk checks are free-space observations, not enforcement of the supervisor's state limit. Dashboard presence does not establish freshness or rendering correctness. It does not implement heartbeat, ACK, automatic recovery, or retention. The original manual SSH time comparison remains a separate check.

See [validation](../docs/VALIDATION.md) for the recorded lab results.
