# CTF ONE-PAGE CHEAT SHEET (BlackArch / offline)

Decision rule up top: run `./triage.sh <file>` on ANY unknown file FIRST. Then pick a category below.

---
## WEB EXPLOITATION
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| nuclei | `nuclei -u http://T -t ~/nuclei-templates/` | First pass on any web target; known CVEs/misconfigs/exposures |
| ffuf | `ffuf -u http://T/FUZZ -w WL -mc 200,301,302,403` | Dir/file/vhost/param discovery; find hidden endpoints |
| sqlmap | `sqlmap -u "http://T/?id=1" --batch --dbs` | Any param that looks injectable; dump DB |
| gobuster | `gobuster dir -u http://T -w WL -x php,txt,bak` | Fast dir brute when ffuf unavailable |
| wpscan | `wpscan --url http://T --enumerate u,p,t` | Target is WordPress |
| burpsuite | `burpsuite &` | Manual request tamper, repeater, intruder |
> Flow: nuclei → ffuf dirs → inspect source/cookies/JS → sqlmap/XSS/LFI/SSTI by hand.
> Quick checks: `?file=../../../../etc/passwd` (LFI), `{{7*7}}` (SSTI), `' OR 1=1-- -` (SQLi), look in HTML comments / robots.txt / .git.

## BINARY / CRYPTO
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| RsaCtfTool | `RsaCtfTool --publickey key.pub --private` | RSA with weak/known params (small e, close primes, N factorable) |
| factordb (offline: yafu) | `yafu "factor(N)"` | Need to factor a modulus N |
| CyberChef (local) | open `/usr/share/.../CyberChef.html` | Unknown encoding/cipher chaining; magic wand |
| hashcat | `hashcat -m 0 -a 0 hash rockyou.txt` | Crack hashes (`-m 0` md5, 100 sha1, 1800 sha512crypt) |
| john | `john --wordlist=rockyou.txt hash.txt` | Crack /etc/shadow, zip/pdf hashes (`zip2john`,`pdf2john`) |
| openssl | `openssl enc -d -aes-256-cbc -in f -k pass` | Decrypt known-algo blobs; inspect certs |
> Rule: base64/hex/rot → CyberChef. RSA → RsaCtfTool. Classic cipher → quipqiup/dcode mindset. Hash → identify (`hashid`) then hashcat/john.

## FORENSICS / STEGO
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| binwalk | `binwalk -e file` | Any file may hide embedded files/archives |
| zsteg | `zsteg -a img.png` | PNG/BMP LSB stego |
| steghide | `steghide extract -sf img.jpg` | JPG/WAV with a passphrase |
| foremost | `foremost -i disk.img -o out/` | Carve files from disk/memory image |
| volatility3 | `vol -f mem.raw windows.pslist` | Memory dump analysis |
| exiftool | `exiftool file` | Metadata, hidden comments, GPS |
> Rule: image → zsteg(png)/steghide(jpg)+strings+exiftool. Disk/dump → binwalk/foremost/volatility. Audio → Sonic Visualiser spectrogram.

## REVERSING
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| ghidra | `ghidra &` | Full decompile of any binary |
| radare2 | `r2 -A bin` then `afl; pdf @main` | Fast CLI disasm/patch/debug |
| gdb-gef/pwndbg | `gdb ./bin` | Dynamic analysis, exploit dev |
| strings+ltrace | `ltrace ./bin` / `strace ./bin` | Quick behaviour / hidden strings/flag |
| pwntools | `python -c 'from pwn import *'` | Build exploit scripts for pwn |
| upx | `upx -d bin` | Binary is UPX-packed |
> Rule: `file` + `strings` first. Static → ghidra/r2. Dynamic/pwn → gdb+pwntools. Check for `system`, `strcmp`, format strings, gets/overflow.

## OSINT
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| exiftool | `exiftool img` | Photo challenge — GPS/device/time |
| sherlock | `sherlock username` | Find accounts across sites by handle |
| theHarvester | `theHarvester -d domain -b all` | Emails/subdomains/hosts for a domain |
| whois / dig | `whois dom` / `dig ANY dom` | Domain ownership, DNS records, TXT flags |
| recon-ng | `recon-ng` | Structured multi-module recon |
| spiderfoot | `spiderfoot -l 127.0.0.1:5001` | Broad automated pivoting (local) |
> Rule: image→exiftool+reverse image. handle→sherlock. domain→whois/dig/theHarvester. Pivot on names, emails, reused usernames; check Wayback.

## PCAP / NETWORK
| Tool | Syntax | Reach for it when |
|------|--------|-------------------|
| wireshark | `wireshark cap.pcap` | Visual inspect; Follow TCP Stream |
| tshark | `tshark -r cap -Y http.request -T fields -e http.host` | Scriptable filtering/extraction |
| tcpflow | `tcpflow -r cap -o out/` | Reassemble TCP streams to files |
| networkminer | `networkminer` | Auto-carve files/creds/images from pcap |
| scapy | `scapy` | Craft/parse packets programmatically |
| zeek | `zeek -r cap.pcap` | Protocol logs (conn/http/dns/files) |
> Rule: Open in Wireshark → Statistics>Protocol Hierarchy → Follow Streams. Export objects (File>Export Objects>HTTP). Grep creds: `tshark -r cap -Y 'http.authorization'`. USB/keyboard pcap → decode HID.

---
## FAST REFLEXES
- Unknown file: `./triage.sh f` — reads file/exif/binwalk/strings/hashes/stego.
- Flag format: `grep -raoE 'FLAG\{[^}]+\}|CTF\{[^}]+\}' .`
- Wordlists: rockyou `/usr/share/wordlists/rockyou.txt`; dirs `/usr/share/seclists/`.
- Decode anything: local CyberChef magic wand.
- KOTH: `./koth_recon.sh <ip>` then patch your own box, hold flag, watch cron/SUID.
