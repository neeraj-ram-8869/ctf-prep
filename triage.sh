#!/usr/bin/env bash
# triage.sh — first-look triage of an unknown CTF file.
# Usage: ./triage.sh <file>
# Dumps file/exif/binwalk/strings/hashes + image stego checks into ./<file>.triage/
# Offline only. BlackArch tools assumed; missing tools are skipped with a note.
set -u

[ $# -eq 1 ] || { echo "Usage: $0 <file>"; exit 1; }
TARGET="$1"
[ -f "$TARGET" ] || { echo "[!] Not a file: $TARGET"; exit 1; }

BASE="$(basename "$TARGET")"
OUT="${BASE}.triage"
mkdir -p "$OUT"
ABS="$(readlink -f "$TARGET")"

have(){ command -v "$1" >/dev/null 2>&1; }
run(){ # run <logfile> <cmd...>
  local log="$OUT/$1"; shift
  if have "$1"; then
    echo "[*] $* -> $log"
    "$@" >"$log" 2>&1
  else
    echo "[-] skip (not installed): $1"
  fi
}

echo "==== TRIAGE: $BASE ===="
echo "Abs path: $ABS" | tee "$OUT/00_info.txt"

# 1. file type
if have file; then file "$ABS" | tee -a "$OUT/00_info.txt"; fi

# 2. metadata
run "01_exiftool.txt" exiftool "$ABS"

# 3. hashes
echo "[*] hashes -> $OUT/02_hashes.txt"
{
  for h in md5sum sha1sum sha256sum; do
    have "$h" && "$h" "$ABS"
  done
} > "$OUT/02_hashes.txt" 2>&1
cat "$OUT/02_hashes.txt"

# 4. strings (ascii + wide), length >=6
if have strings; then
  echo "[*] strings -> $OUT/03_strings.txt"
  { strings -n 6 "$ABS"; echo "---- 16-bit ----"; strings -e l -n 6 "$ABS"; } > "$OUT/03_strings.txt" 2>&1
  echo "[*] flag grep -> $OUT/04_flaghits.txt"
  grep -aoiE '(flag|ctf|key|secret|pass(word)?)[^ ]{0,40}' "$OUT/03_strings.txt" | sort -u > "$OUT/04_flaghits.txt"
  grep -aoiE '[a-z0-9_]+\{[^}]{1,60}\}' "$ABS" 2>/dev/null | sort -u >> "$OUT/04_flaghits.txt"
  [ -s "$OUT/04_flaghits.txt" ] && { echo "    >> candidate hits:"; sed 's/^/       /' "$OUT/04_flaghits.txt"; }
fi

# 5. embedded content
run "05_binwalk.txt" binwalk "$ABS"
if have binwalk; then
  echo "[*] binwalk -e (extract) -> $OUT/_extracted/"
  ( cd "$OUT" && binwalk --run-as=root -e -C _extracted "$ABS" >>"binwalk_extract.log" 2>&1 ) \
    || binwalk -e -C "$OUT/_extracted" "$ABS" >>"$OUT/binwalk_extract.log" 2>&1
fi

# 6. image-specific stego
MIME="$(file -b --mime-type "$ABS" 2>/dev/null)"
case "$MIME" in
  image/*)
    echo "[*] image detected ($MIME) -> stego checks"
    case "$MIME" in
      image/png|image/bmp) run "06_zsteg.txt" zsteg -a "$ABS" ;;
    esac
    if have steghide; then
      echo "[*] steghide (empty + 'password' passphrase) -> $OUT/07_steghide.txt"
      { echo "== empty pass =="; steghide extract -sf "$ABS" -p "" -xf "$OUT/steghide_empty.out";
        echo "== pass=password =="; steghide extract -sf "$ABS" -p "password" -xf "$OUT/steghide_pw.out";
      } > "$OUT/07_steghide.txt" 2>&1
    fi
    run "08_pngcheck.txt" pngcheck -vtp7 "$ABS"
    ;;
  *) echo "[*] not an image ($MIME) — stego checks skipped" ;;
esac

echo
echo "==== DONE. Review: $OUT/ ===="
echo "Start with: 00_info.txt, 04_flaghits.txt, 05_binwalk.txt, then 03_strings.txt"
