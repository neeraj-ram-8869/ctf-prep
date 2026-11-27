# 🚩 ctf-prep

A compact, **offline-capable** CTF field kit for BlackArch / Kali Linux — a printable cheat sheet plus three automation scripts for first-look triage, King-of-the-Hill recon, and OSINT. Built to be run with **no internet and no AI** during a live event.

> Everything assumes the tools are already installed (BlackArch full / Kali). Scripts gracefully **skip any tool that isn't present** (`[-] skip (not installed)`), so nothing crashes on a trimmed box.

## Contents

| File | Purpose |
|------|---------|
| [`CHEATSHEET.md`](CHEATSHEET.md) | One-page reference — 6 categories, 4–6 essential tools each, syntax + a "when to reach for this" decision rule. Print it. |
| [`triage.sh`](triage.sh) | First-look analysis of any unknown challenge file. |
| [`koth_recon.sh`](koth_recon.sh) | King-of-the-Hill: remote target recon **and** local privesc/persistence hardening survey. |
| [`osint_recon.sh`](osint_recon.sh) | OSINT scaffold for image / username / domain challenges. |

## Quick start

```bash
git clone https://github.com/neeraj-ram-8869/ctf-prep.git
cd ctf-prep
chmod +x *.sh
```

## Usage

### `triage.sh` — unknown file
Runs `file`, `exiftool`, hashes (md5/sha1/sha256), `strings` (+ flag grep), `binwalk -e`, and image stego checks (`zsteg`/`steghide`/`pngcheck`). All output lands in `<file>.triage/`.

```bash
./triage.sh suspicious.png
# review: 00_info.txt -> 04_flaghits.txt -> 05_binwalk.txt -> 03_strings.txt
```

### `koth_recon.sh` — King of the Hill

```bash
./koth_recon.sh 10.10.10.5     # remote: nmap -sC -sV -p- + per-service enum (21,22,80,443,445,3306,3389)
./koth_recon.sh --local        # survey YOUR box: SUID, writable paths, cron/timers, sudo/caps, listeners
```
Enumerate the target, then run `--local` on your own box to find and close the vectors others will use against you.

### `osint_recon.sh` — OSINT

```bash
./osint_recon.sh image photo.jpg   # EXIF + GPS + map link + reverse-search guide
./osint_recon.sh user  johndoe     # sherlock/maigret account enumeration + pivots
./osint_recon.sh domain target.io  # whois/dig/theHarvester/subfinder + Wayback & crt.sh
```

## Notes

- `binwalk -e` and several `nmap` scripts want **root/sudo**.
- Wordlist paths assume SecLists at `/usr/share/seclists/` and `rockyou` at `/usr/share/wordlists/rockyou.txt`.
- Reverse-image-search and Wayback steps emit **URLs to open when online** — the scripts themselves make no network calls beyond your explicit scans/lookups.
- Run each script once on a test file/VM before an event so you know the output layout cold.

## License

MIT — see [`LICENSE`](LICENSE). Use only against systems you are authorized to test (CTF ranges, your own labs).
