> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Automatic Window Manager v0.1.0

An offline network window planner for AI-Assisted Network SOC MiniLab. Requires the
existing Evidence Manager v0.1.0 and the Detection Engine configuration.

## Why

The existing detection engine groups network evidence by capture hash. A test
with 12 packets from the recorded ICMP scenario produced zero alerts when
analyzed as two separate captures and one ICMP alert after merging the captures.
The six echo requests were observed over 0.511415259 seconds. This is a targeted
regression experiment, not a general detection accuracy measurement.

## Usage

From the project directory:

```sh
python3 -m unittest -v test_window_manager
python3 window_manager.py --target-session live/captures/session_20261204T122211Z_8ad9e6f7
```

The default operation is read-only. It selects whole completed sessions on the
same interface covering the target session and the preceding maximum configured
rule window (180 seconds for the reference configuration). It validates selected
manifest inventories, identifies nominal time gaps and refuses overlapping
sessions. It does not hash packet data in planning mode. It never uses the
current wall clock to select historical context.

Optional offline network-only dataset preparation:

```sh
python3 window_manager.py --target-session live/captures/session_20261204T122211Z_8ad9e6f7 --prepare-network
```

This invokes the existing Evidence Manager for hash-verified copies and merging.
Batches are stored separately under `live/window_batches/` and contain a
`window_plan.json`. A gap is reported but does not prevent explicit offline
preparation. No original evidence is changed. No alerts are published.

## Limitations

- Whole sessions can contain packets outside the requested interval.
- Collector start/finish timestamps describe nominal session intervals, not
  actual packet coverage. A nominally gap-free plan cannot prove zero packet loss.
- Bounded capture sessions may have real gaps between invocations; continuous
  acquisition uses the separate continuous runner for closed groups. HTTP reassembly
  can require context beyond rule windows.
- This standalone network planner does not perform SSH temporal selection,
  cross-window deduplication or continuous orchestration. Those are handled by
  the integrated pipeline. Repeated offline analyses must not be published directly.
- Planner tests use synthetic manifests and a mocked Evidence Manager for preparation.
