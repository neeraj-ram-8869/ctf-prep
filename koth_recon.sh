#!/usr/bin/env bash
# koth_recon.sh — King of the Hill recon + local privesc/persistence survey.
# Usage: ./koth_recon.sh <target_ip>        (remote recon of a target box)
#        ./koth_recon.sh --local            (survey THIS box: privesc/persistence vectors)
# Offline, BlackArch tools. Output -> ./koth_<target>_<ts>/
set -u
TS="$(date +%H%M%S)"
have(){ command -v "$1" >/dev/null 2>&1; }

# ---------------- LOCAL MODE ----------------
if [ "${1:-}" = "--local" ]; then
  OUT="koth_local_$TS"; mkdir -p "$OUT"
  echo "==== LOCAL PRIVESC / PERSISTENCE SURVEY -> $OUT ===="
  { id; hostname; uname -a; cat /etc/os-release 2>/dev/null; } > "$OUT/00_whoami.txt" 2>&1
  echo "[*] SUID/SGID binaries -> 01_suid.txt"
  { find / -perm -4000 -type f 2>/dev/null; echo "--- SGID ---"; find / -perm -2000 -type f 2>/dev/null; } > "$OUT/01_suid.txt"
  echo "[*] world-writable files/dirs -> 02_writable.txt"
  { echo "== writable dirs =="; find / -writable -type d 2>/dev/null;
    echo "== writable files (not /proc) =="; find / -path /proc -prune -o -perm -0002 -type f -print 2>/dev/null; } > "$OUT/02_writable.txt"
  echo "[*] cron / timers / startup -> 03_persistence.txt"
  { echo "== /etc/crontab =="; cat /etc/crontab 2>/dev/null;
    echo "== /etc/cron.* =="; ls -la /etc/cron.* 2>/dev/null;
    echo "== user crontab =="; crontab -l 2>/dev/null;
    echo "== systemd timers =="; systemctl list-timers --all 2>/dev/null;
    echo "== enabled services =="; systemctl list-unit-files --state=enabled 2>/dev/null;
    echo "== rc.local / profile.d =="; cat /etc/rc.local 2>/dev/null; ls -la /etc/profile.d/ 2>/dev/null; } > "$OUT/03_persistence.txt"
  echo "[*] sudo / capabilities / creds -> 04_escalation.txt"
  { echo "== sudo -l =="; sudo -n -l 2>/dev/null;
    echo "== capabilities =="; getcap -r / 2>/dev/null;
    echo "== PATH =="; echo "$PATH";
    echo "== interesting readable =="; ls -la /etc/shadow /etc/passwd 2>/dev/null;
    echo "== keys/history =="; find / \( -name "id_rsa" -o -name "*.kdbx" -o -name ".bash_history" \) 2>/dev/null | head; } > "$OUT/04_escalation.txt"
  echo "[*] listening services / logged-in users -> 05_net_users.txt"
  { echo "== listening =="; ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null;
    echo "== who =="; who; w;
    echo "== active conns =="; ss -tanp 2>/dev/null | head -50; } > "$OUT/05_net_users.txt"
  echo "==== DONE. Harden with: fix writable paths, audit cron/SUID, change creds, watch 05_net_users.txt ===="
  grep -q linpeas <<<"$(compgen -c)" 2>/dev/null; have linpeas && echo "[tip] linpeas is installed — run it for a deeper pass."
  exit 0
fi

# ---------------- REMOTE MODE ----------------
[ $# -eq 1 ] || { echo "Usage: $0 <target_ip> | --local"; exit 1; }
T="$1"
OUT="koth_${T//[^0-9A-Za-z]/_}_$TS"; mkdir -p "$OUT"
echo "==== KOTH REMOTE RECON: $T -> $OUT ===="

# 1. full port + service + default scripts
if have nmap; then
  echo "[*] nmap -sC -sV -p- (full) -> 01_nmap_full.txt  (this takes a while)"
  nmap -sC -sV -p- -T4 --open -oN "$OUT/01_nmap_full.txt" "$T" >/dev/null 2>&1
  echo "[*] nmap UDP top-50 -> 01_nmap_udp.txt"
  nmap -sU --top-ports 50 -T4 -oN "$OUT/01_nmap_udp.txt" "$T" >/dev/null 2>&1 &
else
  echo "[!] nmap missing — aborting remote recon"; exit 1
fi

OPEN="$(grep -oE '^[0-9]+/open' "$OUT/01_nmap_full.txt" | cut -d/ -f1 | tr '\n' ' ')"
echo "[*] open ports: ${OPEN:-none found yet}"
portopen(){ grep -qE "^$1/open" "$OUT/01_nmap_full.txt"; }

# 2. service-specific enum
portopen 21 && { echo "[*] FTP(21)";   nmap -p21 --script ftp-anon,ftp-syst "$T" -oN "$OUT/svc_21_ftp.txt" >/dev/null 2>&1; }
portopen 22 && { echo "[*] SSH(22)";    nmap -p22 --script ssh2-enum-algos,ssh-auth-methods "$T" -oN "$OUT/svc_22_ssh.txt" >/dev/null 2>&1; }
if portopen 80 || portopen 443; then
  for P in 80 443; do portopen $P || continue
    SCHEME=http; [ $P = 443 ] && SCHEME=https
    echo "[*] HTTP($P)"
    have whatweb && whatweb "$SCHEME://$T:$P" > "$OUT/svc_${P}_whatweb.txt" 2>&1
    have nuclei  && nuclei -u "$SCHEME://$T:$P" -t ~/nuclei-templates/ -silent > "$OUT/svc_${P}_nuclei.txt" 2>&1 &
    have ffuf    && ffuf -u "$SCHEME://$T:$P/FUZZ" -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,204,301,302,307,401,403 -of csv -o "$OUT/svc_${P}_ffuf.csv" >/dev/null 2>&1 &
    nmap -p$P --script http-enum,http-title,http-headers "$T" -oN "$OUT/svc_${P}_nmap.txt" >/dev/null 2>&1
  done
fi
portopen 445 && { echo "[*] SMB(445)";  have enum4linux && enum4linux -a "$T" > "$OUT/svc_445_enum4linux.txt" 2>&1; nmap -p445 --script smb-enum-shares,smb-os-discovery,smb-vuln-* "$T" -oN "$OUT/svc_445_nmap.txt" >/dev/null 2>&1; have smbclient && smbclient -L "//$T" -N > "$OUT/svc_445_shares.txt" 2>&1; }
portopen 3306 && { echo "[*] MySQL(3306)"; nmap -p3306 --script mysql-info,mysql-empty-password,mysql-enum "$T" -oN "$OUT/svc_3306_mysql.txt" >/dev/null 2>&1; }
portopen 3389 && { echo "[*] RDP(3389)";  nmap -p3389 --script rdp-ntlm-info "$T" -oN "$OUT/svc_3389_rdp.txt" >/dev/null 2>&1; }
portopen 139 && nmap -p139 --script smb-os-discovery "$T" -oN "$OUT/svc_139_nmap.txt" >/dev/null 2>&1

wait
echo "==== DONE. Review 01_nmap_full.txt then svc_*.txt. Then './koth_recon.sh --local' on YOUR box to harden. ===="
