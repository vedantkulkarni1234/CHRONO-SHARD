<div align="center">
  <img src="https://github.com/user-attachments/assets/7dd3ddf9-31f7-4488-99ee-20fa94363cc7" width="168" alt="CHRONO-SHARD project artwork">
  <h1>CHRONO-SHARD</h1>
  <p><strong>A Rust terminal workbench for digital-forensics timelines.</strong></p>
  <p><a href="https://github.com/vedantkulkarni1234/CHRONO-SHARD/releases/tag/v0.1.0">Download v0.1.0</a> · <a href="#quick-start">Quick start</a> · <a href="#evidence-and-privacy">Evidence &amp; privacy</a></p>
</div>

## Overview

CHRONO-SHARD brings host artifacts into a chronological view for digital forensics and incident response (DFIR). Use it to inspect what happened around an event, find clusters worth investigating, and export a Markdown report for review.

| Capability | What it gives you |
| --- | --- |
| **Collect** | Host artifacts such as file timestamps, authentication records, shell history, and browser history, depending on the operating system and permissions. |
| **Correlate** | A merged timeline with duplicate events removed and unusually dense periods highlighted for review. |
| **Inspect** | A keyboard-driven terminal interface for filtering events and reviewing their details. |
| **Report** | Markdown export and optional Gemini-assisted analysis. Review generated interpretations against the evidence. |

## Quick start

Use a test VM or an authorized lab host. Check the supported options before starting a collection.

| Platform | Release asset | First command |
| --- | --- | --- |
| Windows | [`chrono-shard.exe`](https://github.com/vedantkulkarni1234/CHRONO-SHARD/releases/download/v0.1.0/chrono-shard.exe) | `.\chrono-shard.exe --help` in PowerShell |
| Debian / Ubuntu (amd64) | [`chrono-shard_0.1.0-1_amd64.deb`](https://github.com/vedantkulkarni1234/CHRONO-SHARD/releases/download/v0.1.0/chrono-shard_0.1.0-1_amd64.deb) | After installation: `chrono-shard --help` |

Install the downloaded Debian package with:

```bash
sudo apt install ./chrono-shard_0.1.0-1_amd64.deb
```

Or build from source with a stable Rust toolchain:

```bash
git clone https://github.com/vedantkulkarni1234/CHRONO-SHARD.git
cd CHRONO-SHARD
cargo build --locked --release
cargo run --locked --release -- --help
```

### Work with the timeline

On an authorized host, run `chrono-shard` to open the terminal interface. Use `Tab` to switch panes, `f` to filter events, `b` to jump to the next burst, and `e` to export the report. Run `chrono-shard --export incident_report.md` for Markdown export without opening the interface.

## Evidence and privacy

- **Live collection:** Use only on systems you are authorized to inspect. Available evidence varies by platform and privileges. A timeline from a live host is not a substitute for preserving original evidence.
- **Simulation:** In the current implementation, `--simulate` creates demo artifacts and then still runs a live collection. It is not an isolated fixture mode. Use a disposable lab VM rather than your daily machine.
- **Optional cloud analysis:** Gemini-assisted analysis can send selected telemetry to Google. Leave `GEMINI_API_KEY` unset and do not pass an API key when working with sensitive evidence unless that transfer is explicitly authorized. Treat AI summaries and burst flags as leads, not findings.
- **Sharing reports:** Remove private paths, account identifiers, and other case data before posting output in a public issue.

## How it works

```mermaid
flowchart LR
    A["Host artifacts"] --> B["Collection"]
    B --> C["Timeline correlation"]
    C --> D["Terminal inspector"]
    C --> E["Markdown report"]
    C -.-> F["Optional Gemini analysis"]
    F -.-> D
```

See the [technical explainer](CHRONO_SHARD_EXPLAINER.md) for more detail. For a bug report, include the version, operating system, and a sanitized description of what you expected and what happened.

## License

The project declares `MIT OR Apache-2.0` in [Cargo.toml](Cargo.toml). The repository does not currently include standalone license text files.
