# Rootkit Detector

A small Python script that runs basic checks for signs of a rootkit on a Linux system. It uses only the Python standard library.

## Checks

- **Hidden processes:** compares the process IDs in `/proc` with the output of `ps`
- **Kernel modules:** flags loaded modules whose names start with `root` or `rk`
- **Binary integrity:** compares the MD5 hashes of `/bin/ls` and `/bin/ps` with stored values
- **Device entries:** looks for names containing `rootkit` or `rk` in `/dev`

## Usage

```bash
git clone https://github.com/qasimakbar7534/root-kit-detecter.git
cd root-kit-detecter
sudo python3 root.py
```

## Limitations

This is a learning project, not a replacement for a full security scanner.

- The hashes in `root.py` must be replaced with values from a trusted copy of your own system. Otherwise, `ls` and `ps` are reported as mismatched even when they are clean.
- Name matching can flag harmless modules and devices, and misses rootkits that use other names.
- A process that ends during the check can be reported as hidden.
