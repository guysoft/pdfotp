#!/usr/bin/env bash
# Builds encrypted sample PDFs with qpdf and checks pdfotp against them.
set -u
cd "$(dirname "$0")/.." || exit 1

BIN=./pdfotp
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fails=0

have() { command -v "$1" >/dev/null 2>&1; }

# Minimal one-page PDF to encrypt.
cat > "$TMP/min.pdf" <<'PDF'
%PDF-1.4
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj
3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj
trailer<</Root 1 0 R/Size 4>>
%%EOF
PDF

check() { # name expected file [extra args...]
    local name=$1 expected=$2 file=$3
    shift 3
    local got
    got=$("$BIN" -q "$@" "$file" 2>/dev/null)
    if [ "$got" = "$expected" ]; then
        printf 'ok   %-34s -> %s\n' "$name" "$got"
    else
        printf 'FAIL %-34s -> got "%s", want "%s"\n' "$name" "$got" "$expected"
        fails=$((fails + 1))
    fi
}

if have qpdf; then
    # AES-128 (R4), AES-256 (R6) and RC4-128 (R3) samples, user password 8241.
    qpdf --encrypt 8241 8241 128 --use-aes=y -- "$TMP/min.pdf" "$TMP/r4.pdf" 2>/dev/null
    qpdf --encrypt 8241 8241 256 -- "$TMP/min.pdf" "$TMP/r6.pdf" 2>/dev/null
    qpdf --allow-weak-crypto --encrypt 8241 8241 128 --use-aes=n -- \
        "$TMP/min.pdf" "$TMP/r3.pdf" 2>/dev/null

    check "R4 AES-128, 4 digits" 8241 "$TMP/r4.pdf" -m 1 -M 6
    check "R6 AES-256, 4 digits" 8241 "$TMP/r6.pdf" -m 1 -M 6
    check "R3 RC4-128, 4 digits" 8241 "$TMP/r3.pdf" -m 1 -M 6
    check "single check (--check)" 8241 "$TMP/r4.pdf" --check 8241
    check "stdin" 8241 - -m 1 -M 6 < "$TMP/r4.pdf"

    # A password outside the searched space must exit 1.
    "$BIN" -q -m 1 -M 3 "$TMP/r4.pdf" >/dev/null 2>&1
    if [ $? -eq 1 ]; then
        echo "ok   not-found exit status"
    else
        echo "FAIL not-found exit status"
        fails=$((fails + 1))
    fi

    # Wordlist mode.
    printf 'aaaa\nbbbb\n8241\n' > "$TMP/words.txt"
    check "wordlist" 8241 "$TMP/r4.pdf" -w "$TMP/words.txt"
else
    echo "skip qpdf-based tests (qpdf not installed)"
fi

# The sample shipped in examples/ (AES-128, /P -2620, 6-digit code).
if [ -f examples/sample-letter.pdf ]; then
    check "shipped example, 6 digits" 996666 examples/sample-letter.pdf -m 6 -M 6
    check "shipped example, --check"  996666 examples/sample-letter.pdf --check 996666
    "$BIN" -q --check 000000 examples/sample-letter.pdf >/dev/null 2>&1
    if [ $? -eq 1 ]; then
        echo "ok   shipped example rejects a wrong code"
    else
        echo "FAIL shipped example rejects a wrong code"
        fails=$((fails + 1))
    fi
fi

if [ "$fails" -eq 0 ]; then
    echo "all tests passed"
    exit 0
fi
echo "$fails test(s) failed"
exit 1
