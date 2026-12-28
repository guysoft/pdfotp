# pdfotp

Recover the short password of a PDF that you are allowed to open — typically the
6-digit code that banks, insurers and utility companies send by SMS.

```
$ pdfotp statement.pdf
pdfotp 1.0.0: statement.pdf, /R 4 /V 4, 128-bit
  charset "0123456789", lengths 1-8, 111111110 candidates
  1111111/111111110  425000/s  2.6s
123456
$ qpdf --password=123456 --decrypt statement.pdf statement-open.pdf
```

## Why this exists

A lot of institutions now mail you a PDF "protected by a personal code we have
sent to your mobile phone". Often the code never arrives — the SMS is filtered,
the number on file is wrong, the link expired, you are abroad, or the page just
says *"the code was sent"* forever.

You do not actually need that SMS. The password is verified **by the PDF reader,
locally**: there is no server to call, no attempt counter and no rate limit. The
file only contains a salted hash of the password (and a copy of its own
encryption key, wrapped with that password). So the honest description is: the
"secret code" is not a secret at all, it is a speed bump — and a 6-digit speed
bump is a million guesses, which a laptop walks through in a couple of seconds.

So instead of waiting for an OTP that never comes, or calling support and
waiting on hold, recover the code yourself in seconds:

```bash
pdfotp letter-from-my-bank.pdf          # digits, 1-8 characters
```

## Install

```bash
make
sudo make install        # optional
```

Requirements: a C compiler, OpenSSL headers (`libssl-dev`), pthreads. Nothing
else — no Python, no external wordlists.

## Usage

```
pdfotp <file.pdf> [options]
pdfotp - [options]            # read the PDF from stdin

  -c, --charset <chars>  characters to try (default: 0123456789)
  -m, --min <n>          shortest password length (default 1)
  -M, --max <n>          longest password length  (default 8)
  -w, --wordlist <file>  try one candidate per line instead
  -t, --threads <n>      worker threads (default: all cores)
      --check <pass>     test a single password and exit
  -q, --quiet            no progress output
  -h, --help             help
  -V, --version          version
```

The password goes to **stdout** and everything else to **stderr**, so it pipes
cleanly:

```bash
PW=$(pdfotp -q invoice.pdf)
qpdf --password="$PW" --decrypt invoice.pdf invoice-open.pdf
pdftotext -layout invoice-open.pdf - | less
```

Other useful invocations:

```bash
pdfotp doc.pdf -m 4 -M 4                      # 4-digit PIN only
pdfotp doc.pdf -m 6 -M 6 -t 4                 # 6 digits on 4 cores
pdfotp doc.pdf -c 0123456789abcdef -m 1 -M 6  # hex-ish codes
pdfotp doc.pdf -w candidates.txt              # your own guesses
pdfotp doc.pdf --check 123456                 # is this the password?
```

Exit status: `0` found, `1` not found, `2` error / not encrypted.

## Supported PDF encryption

| /R | /V | Cipher                     | Supported |
|----|----|----------------------------|-----------|
| 2  | 1  | RC4 40-bit                 | yes |
| 3  | 2  | RC4 up to 128-bit          | yes |
| 4  | 4  | RC4 or AES-128             | yes |
| 5  | 5  | AES-256                    | yes (user password) |
| 6  | 5  | AES-256                    | yes (user password) |

R5/R6 are checked through ISO 32000-2 Algorithm 2.B; R2-R4 through the classic
MD5 + RC4 key derivation. The tool tells you which one it detected:

```
$ pdfotp mystery.pdf -q -m 6 -M 6
pdfotp 1.0.0: mystery.pdf, /R 6 /V 5, 256-bit
```

## Benchmarks

AMD Ryzen 9 4900HS, 8 cores / 16 threads, OpenSSL 3.6, `-O3`. The whole search
space is always enumerated, so these numbers are the worst case (a hit is
usually found before the end).

| format | 4 digits (10⁴) | 6 digits (10⁶) | 7 digits (10⁷) | 8 digits (10⁸) |
|--------|---------------|---------------|---------------|---------------|
| R2-R4 (RC4/AES-128) | < 0.05 s | 2.6 s | 26 s | 4.4 min |
| R5-R6 (AES-256)     | 0.45 s   | 45 s   | 7.4 min | 74 min |

Throughput: ~420 000 candidates/s for R4, ~25 000 candidates/s for R6 (16 threads).

Real case that motivated the tool: a lender's mortgage statement, R4/AES-128,
password = 6 digits delivered "by SMS" that never arrived. Full 1-8 digit sweep
found it in **2.6 seconds**.

## Limitations

* R5/R6: only the **user** password is attacked (the one a reader asks for). A
  file with an empty user password and only an owner password is opened for you
  by any reader anyway, so that case is not covered.
* CPU only, no GPU backend. 8-digit numeric is the practical ceiling for R4;
  for R6 expect minutes, not seconds.
* Only `/Filter /Standard`. Public-key (`/Adobe.PPKLite`) encryption is not
  supported.
* It recovers the password. It does not strip it — use `qpdf --decrypt` for that.

## How it works, in one paragraph

For R2-R4 the file stores `/O`, `/U`, `/P` and the document ID. The reader
derives a key from your candidate password with MD5 (padded password, `/O`,
`/P`, ID, 50 rounds) and recomputes `/U` with RC4; if 16 bytes match, the
password is right. For R5/R6 `/U` is 48 bytes: SHA-256/384/512 mixed with AES-CBC
(Algorithm 2.B), of which the first 32 bytes are the check and the next 8 the
validation salt. Both checks cost microseconds, which is the entire story of why
this is possible.

## Tests

```bash
make test
```

`tests/test.sh` builds R3/R4/R6 samples with `qpdf` and checks brute force,
`--check`, stdin and wordlist modes. CI runs the same on every push.

## Please use this responsibly

Use it on documents you own or are explicitly authorised to open — your own
bank statement, your own invoice. Recovering the password of a file you are
entitled to read is not the same as breaking into someone else's. This project
exists because "we sent you a code" is a support ritual, not a security
boundary, and waiting on hold to read your own mail is a waste of your life.

## License

MIT.
