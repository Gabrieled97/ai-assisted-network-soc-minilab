# Quickstart — v1.0.0

## Offline detection (no Ollama)

After following the relevant prerequisites in [INSTALLATION.md](INSTALLATION.md), from the Ubuntu repository:

```bash
cd ~/ai-assisted-network-soc-minilab/detection
python3 -B run.py doctor
python3 -B run.py run
```

Requires TShark. Reads ten original captures and one SSH log, writes CSVs under `data/processed/generated`, outputs under `alerts/latest`. Expect six detections on the recorded dataset. The offline unit tests use a restricted fixture reader, not a general TShark replacement.

## Offline replay with AI triage

After the offline detection command succeeds, create a dedicated exchange directory on the Windows host, using the configured shared folder:

```powershell
New-Item -ItemType Directory -Force C:\SOC-LAB\pipeline_exchange_replay | Out-Null
```

From `detection/` on Ubuntu, publish the completed snapshot explicitly (Ollama is not needed for this step):

```bash
python3 -B publish_alerts.py --source alerts/latest/triage_input.json --exchange /media/sf_SOC-LAB/pipeline_exchange_replay
```

From the repository root on Windows, with Ollama active and the required model installed:

```powershell
python -B triage\triage_worker.py --exchange C:\SOC-LAB\pipeline_exchange_replay --state triage\pipeline_state_replay --once
python -B dashboard\soc_dashboard.py --state triage\pipeline_state_replay --output dashboard\soc_dashboard.html
Start-Process dashboard\soc_dashboard.html
```

For the original offline fixtures and a fresh replay state, expect six detections, five cases and one correlated case. In the recorded offline replay all five automatic AI validations passed, with human review still required, and the dashboard showed zero read warnings. AI output and validation results may vary; inspect each result rather than treating a completed process as a guarantee of semantic correctness.

## Complete live pipeline

Use the isolated network and exchange configured in INSTALLATION.md. Start the worker first on Windows:

```powershell
Set-Location C:\ai-assisted-network-soc-minilab
python -B triage\triage_worker.py --exchange C:\SOC-LAB\pipeline_exchange --state triage\pipeline_state
```

On Ubuntu:

```bash
cd ~/ai-assisted-network-soc-minilab/detection
python3 -B acquisition_supervisor.py --state-root live/run1 --sessions 1 --duration 30 --max-files 6 --group-files 2 --policy lab-exact-candidate --interface enp0s3 --exchange /media/sf_SOC-LAB/pipeline_exchange
```

Generate controlled traffic only on the dedicated internal network while the collector is active. For example, from Kali, `ping -c 10 -i 0.1 192.168.1.20` exercises the ICMP threshold if permitted by the guest OS. Actual timing and visibility determine the detection outcome.

A session has up to six 30-second files (nominal 180 s, size rotation may occur earlier). Publication occurs after a completed session. To repeat use `--sessions 0`. Default state cap 4 GiB, free reserve 2 GiB, soft thresholds not quotas. Keep only one collector per interface. Ctrl+C requests stop; wait for collector exit, then allow worker processing to finish before stopping it. There is no ACK, automatic recovery or retention.

On Windows generate the dashboard:

```powershell
python -B dashboard\soc_dashboard.py --state triage\pipeline_state --output dashboard\soc_dashboard.html
Start-Process dashboard\soc_dashboard.html
```

Refresh by rerunning the generator. Case reports under `triage/pipeline_state/cases/` require human review. No recommendations are executed. Open `demo/soc_dashboard.html` to inspect the saved six-case demo without Ollama; original full evidence archives are not included. The saved demo carries an explicit notice about this limitation.

## Tests

From `detection/`, run `python3 -B -m unittest discover -s tests -v`. For the complete acquisition suite, see `.github/workflows/tests.yml` at repository root. From `triage/`, `dashboard/`, and `tools/` separately run `python -B -m unittest -v`. The 300 offline tests passed in the development repository's GitHub Actions workflow on Linux and Windows. These tests use simulated acquisition tools and no model generation. See [validation](docs/VALIDATION.md). Do not rerun AI benchmarks just to install the lab.
