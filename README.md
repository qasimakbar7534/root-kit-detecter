# Rootkit Detector

[![Tests](https://github.com/qasimakbar7534/root-kit-detecter/actions/workflows/tests.yml/badge.svg)](https://github.com/qasimakbar7534/root-kit-detecter/actions/workflows/tests.yml)

A command-line tool that checks a Linux system for signs of a rootkit. It compares what different parts of the system report, because a rootkit that hides from one place often still shows in another.

It needs Python 3.9 or newer and nothing else. A scan only reads from your system. It never removes or repairs anything.

## Quick start

```bash
git clone https://github.com/qasimakbar7534/root-kit-detecter.git
cd root-kit-detecter
sudo python3 -m rootkit_detector scan
```

It also runs without `sudo`, but some checks will be limited or skipped.

Example output:

```text
[ FOUND ] Hidden processes
          ALERT: PID 20223 is in /proc but ps does not show it
[  OK   ] Known rootkit files
[ FOUND ] System programs against their packages
          ALERT: /usr/bin/kill does not match the version its package installed
```

## What it checks

| Check | What it looks for |
| --- | --- |
| `processes` | Processes that are running but missing from `/proc` or `ps`, or hidden by a mount |
| `disguised` | Programs posing as kernel threads, or running from memory or temporary folders |
| `modules` | Kernel modules hidden from `lsmod`, with known rootkit names, or loaded by force |
| `hooks` | Hooks on kernel functions that rootkits use to hide files, processes and ports |
| `preload` | Libraries that `/etc/ld.so.preload` loads into every program |
| `traces` | Files left by known rootkits, such as Ebury, Jynx, KBeast and Phalanx |
| `dev` | Ordinary files and hidden folders in `/dev`, and programs in shared memory |
| `packages` | System programs that differ from the version `dpkg` or `rpm` installed |
| `baseline` | System programs that changed since you saved a baseline |
| `ports` | TCP and UDP ports that are in use but not listed by the kernel |
| `promisc` | Network interfaces that are capturing all traffic |

## Usage

```bash
# Run only some checks, or leave some out
sudo python3 -m rootkit_detector scan --only processes,modules
sudo python3 -m rootkit_detector scan --skip ports

# Save the results as JSON
sudo python3 -m rootkit_detector scan --json > report.json

# List the checks
python3 -m rootkit_detector list
```

### Save a baseline

On a system you trust, record the hashes of its important programs. Later scans compare against them.

```bash
sudo python3 -m rootkit_detector baseline
```

After a system update, run a scan first, then replace the baseline with `baseline --force`. Keep a copy on another device, because an attacker with root access could change the one on this system.

## Reading the results

| Level | Meaning |
| --- | --- |
| `ALERT` | A strong sign that something is hidden or altered. Investigate it. |
| `WARNING` | Unusual, but it can have a harmless cause. |
| `INFO` | Worth knowing, and normal on many systems. |

| Exit code | Meaning |
| --- | --- |
| `0` | No alerts or warnings |
| `1` | At least one alert or warning |
| `2` | A check failed, or the command was wrong |

If you get an alert you can't explain, don't rely on the running system. Disconnect it from the network and examine the disk from a trusted live USB.

## Limitations

- A clean result does not prove that a system is clean. A rootkit in the kernel can deceive any tool that runs on the same system.
- The list of known rootkits is short. The other checks look for behavior instead of names.
- Security tools, debuggers, unofficial drivers and containers can cause warnings.
- The `ports` check briefly tries to reserve each unused port, so a service starting at that moment could fail to get its port. Leave it out with `--skip ports`.

## Development

```bash
python3 -m unittest discover -s tests
```

| Path | Contents |
| --- | --- |
| `rootkit_detector/cli.py` | Commands, output and the list of checks |
| `rootkit_detector/processes.py`, `kernel.py`, `filesystem.py`, `integrity.py`, `network.py` | The checks |
| `tests/` | Tests that run the checks against fake systems |
