#!/usr/bin/env bash
# osint_recon.sh — OSINT scaffold for CTF. Offline/local tools only.
# Usage:
#   ./osint_recon.sh image <file>       -> metadata + GPS + reverse-search URLs
#   ./osint_recon.sh user  <handle>     -> account enumeration across sites
#   ./osint_recon.sh domain <domain>    -> whois/dns/subdomains/wayback
set -u
have(){ command -v "$1" >/dev/null 2>&1; }
MODE="${1:-}"; ARG="${2:-}"
[ -n "$MODE" ] && [ -n "$ARG" ] || { sed -n '2,8p' "$0"; exit 1; }
OUT="osint_${MODE}_$(date +%H%M%S)"; mkdir -p "$OUT"

case "$MODE" in
image)
  [ -f "$ARG" ] || { echo "[!] no such file: $ARG"; exit 1; }
  echo "[*] exiftool (full metadata) -> $OUT/exif.txt"
  have exiftool && exiftool -a -u -g1 "$ARG" | tee "$OUT/exif.txt"
  echo "[*] GPS extract -> $OUT/gps.txt"
  if have exiftool; then
    exiftool -n -GPSLatitude -GPSLongitude "$ARG" | tee "$OUT/gps.txt"
    LAT=$(exiftool -n -s3 -GPSLatitude "$ARG" 2>/dev/null); LON=$(exiftool -n -s3 -GPSLongitude "$ARG" 2>/dev/null)
    [ -n "${LAT:-}" ] && echo "    Map: https://www.openstreetmap.org/?mlat=$LAT&mlon=$LON#map=17/$LAT/$LON" | tee -a "$OUT/gps.txt"
  fi
  echo "[*] strings for hidden text -> $OUT/strings.txt"
  strings -n 6 "$ARG" | grep -aiE 'http|flag|ctf|@|lat|lon|camera|author' | sort -u > "$OUT/strings.txt"
  cat > "$OUT/reverse_search.txt" <<EOF
# Reverse image search (do these in a browser when online):
Google Lens : https://lens.google.com/
Yandex      : https://yandex.com/images/   (best for faces/places)
TinEye      : https://tineye.com/
Bing Visual : https://www.bing.com/visualsearch
# Clues to pivot on: signage language, license plates, architecture, sun angle/shadows, EXIF device+timestamp.
EOF
  echo "[*] reverse-search guide -> $OUT/reverse_search.txt"
  ;;

user)
  echo "[*] sherlock -> $OUT/sherlock.txt"
  have sherlock && sherlock "$ARG" --timeout 10 2>&1 | tee "$OUT/sherlock.txt"
  have maigret  && { echo "[*] maigret -> $OUT/maigret.txt"; maigret "$ARG" --timeout 10 > "$OUT/maigret.txt" 2>&1; }
  cat > "$OUT/manual_pivots.txt" <<EOF
# Handle pivots:
- Same username on GitHub/GitLab -> check repos, commit emails (git log).
- Google the handle in quotes "$ARG"; add site:pastebin.com / site:github.com.
- Gravatar: https://gravatar.com/$ARG  (profile/email hash)
- HaveIBeenPwned breach context (online).
- Check avatars with reverse image search; cross-reference display names.
EOF
  ;;

domain)
  echo "[*] whois -> $OUT/whois.txt";   have whois && whois "$ARG" > "$OUT/whois.txt" 2>&1
  echo "[*] dns records -> $OUT/dns.txt"
  { for R in A AAAA MX NS TXT SOA CNAME; do echo "== $R =="; dig +short "$ARG" "$R"; done; } > "$OUT/dns.txt" 2>&1
  cat "$OUT/dns.txt"
  echo "    (TXT records often hold CTF flags/clues — check above)"
  have theHarvester && { echo "[*] theHarvester -> $OUT/harvester.txt"; theHarvester -d "$ARG" -b bing,duckduckgo,crtsh > "$OUT/harvester.txt" 2>&1; }
  have dnsrecon     && { echo "[*] dnsrecon -> $OUT/dnsrecon.txt"; dnsrecon -d "$ARG" > "$OUT/dnsrecon.txt" 2>&1; }
  have subfinder    && { echo "[*] subfinder -> $OUT/subdomains.txt"; subfinder -d "$ARG" -silent > "$OUT/subdomains.txt" 2>&1; }
  cat > "$OUT/cached_pages.txt" <<EOF
# Cached / historical (online):
Wayback   : https://web.archive.org/web/*/$ARG
Wayback API: http://archive.org/wayback/available?url=$ARG
crt.sh     : https://crt.sh/?q=$ARG   (subdomains via certs)
Google cache / cachedview.nl ; check robots.txt, /.git, /sitemap.xml
EOF
  echo "[*] cached-page guide -> $OUT/cached_pages.txt"
  ;;
*) echo "[!] unknown mode: $MODE (use image|user|domain)"; exit 1 ;;
esac
echo "==== DONE -> $OUT/ ===="
