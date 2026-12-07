# Installation — v1.0.0

Manual installation for an isolated lab. Tested target: Microsoft Windows 11 Home host, VirtualBox, Ubuntu 26.04.1 guest, Kali Linux guest; Python 3.14.4 (Ubuntu), 3.14.10 (Windows), Wireshark CLI tools 4.6.4 and Ollama 0.40.21. Other versions are not certified. No pip dependencies. A full clean-machine installation is not yet verified. The offline package replay and live scenarios were tested on the existing configured lab.

## 1. Prerequisites and networking

Download VirtualBox, Ubuntu, Kali and Python from their official sites: https://www.virtualbox.org/wiki/Downloads, https://ubuntu.com/download/desktop, https://www.kali.org/get-kali/, https://www.python.org/downloads/windows/. Install Python on Windows and ensure `python --version` works. Use adequate host RAM; the lab ran on a 16 GB host. Configure dedicated VMs, not bridged onto production networks.

| Guest / host | Adapter | Example address |
|---|---|---|
| Kali | Internal network SOC-TRAFFIC-LAB | 192.168.1.10/24 |
| Ubuntu | Same internal network | 192.168.1.20/24 |
| Ubuntu | Host-only management adapter | 192.168.56.10/24 |
| Windows | Host-only adapter | 192.168.56.1/24 |

Configure static addresses on the internal network, without a gateway on that segment. For a temporary isolated-lab setup, identify each VM internal adapter with `ip -br addr`, then use `sudo ip link set <interface> up` and `sudo ip addr add <guest-address>/24 dev <interface>` only if that address is not already configured. Replace placeholders with the actual adapter and the matching address above. For persistence configure the existing network manager (NetworkManager or Netplan, as appropriate). Do not alter unrelated adapters. Use NAT temporarily for installation, then disconnect it if desired. Verify interface names using `ip -br addr`. Default capture interface is `enp0s3`. Change the CLI argument if different. Ubuntu is the monitored endpoint, not a network-wide tap.

On Kali, with temporary internet access, install the scenario tools if missing: `sudo apt update` then `sudo apt install nmap curl openssh-client iputils-ping`.

On Ubuntu, with internet temporarily available:

```bash
sudo apt update
sudo apt install python3 tshark wireshark-common openssh-server rsyslog
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark,adm "$USER"
```

Allow non-root capture on the dedicated VM, log out/in, and check `python3 --version`, `tshark --version`, `dumpcap -D`, `mergecap --version`, and `test -r /var/log/auth.log`. If auth.log is absent, verify SSH and rsyslog services and logging configuration. Do not make logs world-readable. For the supplied UTC lab profile, set timezone with `sudo timedatectl set-timezone Etc/UTC`; adjust a copy of the JSON config for a different year, timezone or target IP. Compare UTC clocks manually before live capture. NTP synchronization is recommended; an isolated VM may warn.

## 2. Source and shared folder

Install VirtualBox Guest Additions using the official manual (https://www.virtualbox.org/manual/ch04.html). Create a dedicated host directory `C:\SOC-LAB`, share as `SOC-LAB` with auto-mount and read/write permissions for the lab user only. On Ubuntu add `vboxsf` group membership if required (`sudo usermod -aG vboxsf "$USER"`), log out/in, check `findmnt /media/sf_SOC-LAB`.

Use the same source revision on both local filesystems. Download and extract the v1.0.0 source archive separately on Windows and Ubuntu, or install Git and clone the tagged version using the following examples (internet access is required for download).

Windows (PowerShell):

```powershell
git clone --branch v1.0.0 --single-branch https://github.com/Gabrieled97/ai-assisted-network-soc-minilab.git C:\ai-assisted-network-soc-minilab
```

Ubuntu (Bash, Git installed):

```bash
git clone --branch v1.0.0 --single-branch https://github.com/Gabrieled97/ai-assisted-network-soc-minilab.git ~/ai-assisted-network-soc-minilab
```

These are example repository roots (the directory with README.md). Use a new destination or adapt the commands to your actual paths. Keep acquisition state on Ubuntu local disk, not the shared filesystem.

```powershell
New-Item -ItemType Directory -Force C:\SOC-LAB\pipeline_exchange | Out-Null
```

If AppArmor blocks TShark reading captures, inspect `sudo aa-status` and audit logs first. The original VM required narrowly scoped owner-read rules in the local TShark profile for the project PCAPNGs. For installations using a confined TShark profile, identify the installed profile and its local include. On the tested Ubuntu VM the profile was `/etc/apparmor.d/tshark` and the local include was `/etc/apparmor.d/local/tshark`. Other distributions may use a different name, such as `usr.bin.tshark`. Confirm the actual installed profile and its local include. If the file is readable by the current user (`test -r data/raw/http_normal_traffic.pcapng` from `detection/`) but TShark is denied, edit the local include (on the tested VM: `sudo nano /etc/apparmor.d/local/tshark`). Preserve existing rules and add narrowly scoped `owner` read rules (substitute your actual absolute repository path and username):

```text
owner /home/ubuntu/ai-assisted-network-soc-minilab/detection/data/raw/*.pcapng r,
owner /home/ubuntu/ai-assisted-network-soc-minilab/detection/live/**.pcapng r,
```

If the installed profile has a different name, use that profile and its actual local include instead. Reload only that profile with `sudo apparmor_parser -r /etc/apparmor.d/tshark` (adapt path as needed). In the offline replay, adding the owner-read rule for the new offline capture directory and reloading this profile resolved the read denial. Rerunning the engine extracted all ten captures and generated the expected six alerts. Recheck audit logs if still denied. These example rules are conditional, not a required step on all installations. Do not disable AppArmor or run the pipeline as root to bypass it.

## 3. AI prerequisites (optional for detection-only mode)

Install and start Ollama for Windows (https://ollama.com/download/windows). The exact tested local tag is `qwen3:4b-instruct`. The [official Ollama tag listing](https://ollama.com/library/qwen3/tags) was checked on 2026-12-06: both `qwen3:4b-instruct` and `qwen3:4b-instruct-2507-q4_K_M` list short ID `0edcdef34593`. Use the first tag, which the worker expects. Registry tags can change; compare the complete digest after pulling. The catalog review did not download the model or perform inference; separate target-lab runs used the installed model. A fresh installation pull remains unverified.

```powershell
ollama pull qwen3:4b-instruct
ollama list
ollama show qwen3:4b-instruct
Invoke-RestMethod http://127.0.0.1:11434/api/version
Get-NetTCPConnection -LocalPort 11434 -State Listen | Select-Object LocalAddress,LocalPort
```

Expected tested digest: `0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0` (Q4_K_M). Keep the listener on loopback. Verify the complete installed model manifest digest (not just the short ID):

```powershell
(Invoke-RestMethod http://127.0.0.1:11434/api/tags).models | Where-Object { $_.name -eq "qwen3:4b-instruct" } | Select-Object name,digest
```

If the digest differs, record the discrepancy before running any reproducibility claim. A matching tag alone does not guarantee matching bytes. No `ollama run` is required. If Ollama is absent, omit the AI worker; detection and existing-report dashboard still work.

## 4. Diagnostics

The full-pipeline diagnostics below assume the shared exchange is configured. For offline detection only, use `python3 -B run.py doctor` from `detection/` on Ubuntu; the Windows AI environment is not required.

Ubuntu:

```bash
cd ~/ai-assisted-network-soc-minilab
python3 -B tools/system_doctor.py --project detection --raw-dir detection/data/raw --exchange /media/sf_SOC-LAB/pipeline_exchange
```

Windows:

```powershell
Set-Location C:\ai-assisted-network-soc-minilab
python -B tools\system_doctor.py --project triage --exchange C:\SOC-LAB\pipeline_exchange --dashboard dashboard
```

The Windows Doctor checks Ollama; skip that AI-environment diagnostic for detection-only use. Empty inbox or missing generated HTML may warn. Exit 0 = PASS, 1 = warnings only, 2 = failures. Review warnings before continuing. The Doctor does not generate traffic, change settings, or call model inference. See QUICKSTART.md.
