/*
 * pdfotp - recover a short password (typically an SMS one-time code) from a
 *          PDF that you are allowed to open.
 *
 * A PDF's user password is verified locally by the reader: no server, no
 * attempt counter, no rate limit. A 6-digit code is 10^6 candidates, which a
 * modern CPU walks through in about a second.
 *
 * Supported: /Filter /Standard, security revisions 2-6
 *   R2      RC4 40-bit
 *   R3/R4   RC4 or AES-128  (/V 2 and /V 4)
 *   R5/R6   AES-256         (/V 5, user password only)
 *
 * Requires OpenSSL (MD5, SHA, AES). Use only on documents you own or are
 * otherwise authorised to open.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Guy Sheffer
 */
#if !defined(_WIN32)
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#include <openssl/aes.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

#define VERSION "1.0.0"

/* ISO 32000-1, Algorithm 2 step (a) */
static const unsigned char PAD[32] = {
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E,
    0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68,
    0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A};

typedef struct {
    int V;
    int R;
    int key_bits;
    long long P;
    int encrypt_metadata;
    unsigned char O[64];
    int O_len;
    unsigned char U[64];
    int U_len;
    unsigned char id[64];
    int id_len;
} enc_t;

static const char *g_charset = "0123456789";
static int g_verbose = 1;
static int g_threads = 0;
static volatile int g_found = 0;
static char g_password[256];
static volatile unsigned long long g_done = 0;
static volatile unsigned long long g_total = 0;
static double g_t0 = 0;
static volatile int g_progress_on = 0;

/* ------------------------------------------------------------------ utils */

/* Portable bits: memmem, monotonic clock, CPU count, TTY detection and a
 * millisecond sleep. GNU/Linux gets the system versions; everything else uses
 * the fallbacks below. */
static const void *pdf_memmem(const void *hay, size_t hlen, const void *needle,
                              size_t nlen) {
    if (nlen == 0) return hay;
    if (nlen > hlen) return NULL;
    const unsigned char *h = hay, *n = needle;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0) return h + i;
    }
    return NULL;
}

static double now_sec(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (double)count.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
#endif
}

static void sleep_ms(long ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

static int cpu_count(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return (int)si.dwNumberOfProcessors;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
#endif
}

static int stderr_is_tty(void) {
#ifdef _WIN32
    return _isatty(_fileno(stderr));
#else
    return isatty(2);
#endif
}

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "pdfotp: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(2);
}

static void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) die("out of memory");
    return p;
}

typedef struct {
    unsigned char *buf;
    size_t len;
} file_t;

static file_t read_file(const char *path) {
    int from_stdin = strcmp(path, "-") == 0;
    FILE *f = from_stdin ? stdin : fopen(path, "rb");
    file_t file = {NULL, 0};
    if (!f) die("cannot open %s: %s", path, strerror(errno));

    size_t cap = 1 << 20, len = 0;
    unsigned char *buf = xmalloc(cap);
    for (;;) {
        if (len + 65536 > cap) {
            cap *= 2;
            unsigned char *nb = realloc(buf, cap);
            if (!nb) die("out of memory");
            buf = nb;
        }
        size_t n = fread(buf + len, 1, 65536, f);
        len += n;
        if (n == 0) break;
    }
    if (ferror(f)) die("read error");
    if (!from_stdin) fclose(f);
    file.buf = buf;
    file.len = len;
    return file;
}

static int is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0;
}

static int is_delim(unsigned char c) {
    return is_ws(c) || c == '/' || c == '<' || c == '>' || c == '[' ||
           c == ']' || c == '(' || c == ')';
}

static const unsigned char *find_mem(const unsigned char *hay, size_t hlen,
                                     const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen > hlen) return NULL;
    return pdf_memmem(hay, hlen, needle, nlen);
}

/* Parse a PDF string object (hex or literal) starting at *pp. */
static int parse_pdf_string(const unsigned char **pp, const unsigned char *end,
                            unsigned char *out, int maxout) {
    const unsigned char *p = *pp;
    while (p < end && is_ws(*p)) p++;
    if (p >= end) return -1;

    int n = 0;
    if (*p == '<' && p + 1 < end && p[1] != '<') {
        p++;
        int hi = -1;
        while (p < end && *p != '>') {
            unsigned char c = *p++;
            int v;
            if (is_ws(c)) continue;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return -1;
            if (hi < 0) {
                hi = v;
            } else {
                if (n < maxout) out[n++] = (unsigned char)((hi << 4) | v);
                hi = -1;
            }
        }
        if (hi >= 0 && n < maxout) out[n++] = (unsigned char)(hi << 4);
        if (p < end) p++;
        *pp = p;
        return n;
    }
    if (*p == '(') {
        p++;
        int depth = 1;
        while (p < end) {
            unsigned char c = *p++;
            if (c == '\\') {
                if (p >= end) break;
                unsigned char e = *p++;
                unsigned char o;
                switch (e) {
                case 'n': o = '\n'; break;
                case 'r': o = '\r'; break;
                case 't': o = '\t'; break;
                case 'b': o = '\b'; break;
                case 'f': o = '\f'; break;
                case '(': o = '('; break;
                case ')': o = ')'; break;
                case '\\': o = '\\'; break;
                default:
                    if (e >= '0' && e <= '7') {
                        int v = e - '0';
                        for (int k = 0; k < 2 && p < end && *p >= '0' && *p <= '7'; k++)
                            v = v * 8 + (*p++ - '0');
                        o = (unsigned char)v;
                    } else {
                        o = e;
                    }
                }
                if (n < maxout) out[n++] = o;
                continue;
            }
            if (c == '(') depth++;
            if (c == ')') {
                if (--depth == 0) break;
            }
            if (n < maxout) out[n++] = c;
        }
        *pp = p;
        return n;
    }
    return -1;
}

/* Find "/Key" in a dictionary blob; the key must be followed by a delimiter. */
static const unsigned char *dict_key(const unsigned char *d, size_t len,
                                     const char *key) {
    size_t klen = strlen(key);
    const unsigned char *p = d;
    const unsigned char *end = d + len;
    while (p + klen < end) {
        p = find_mem(p, (size_t)(end - p), key);
        if (!p) return NULL;
        const unsigned char *after = p + klen;
        if (after >= end || is_delim(*after)) return after;
        p += klen;
    }
    return NULL;
}

static int dict_int(const unsigned char *d, size_t len, const char *key,
                    long long *out) {
    const unsigned char *p = dict_key(d, len, key);
    if (!p) return 0;
    const unsigned char *end = d + len;
    while (p < end && is_ws(*p)) p++;
    char *ep = NULL;
    long long v = strtoll((const char *)p, &ep, 10);
    if (ep == (char *)p) return 0;
    *out = v;
    return 1;
}

/* Largest integer value of every "/Key" occurrence. Needed for /Length, which
 * also appears inside crypt filter dictionaries (given in bytes, not bits). */
static int dict_int_max(const unsigned char *d, size_t len, const char *key,
                        long long *out) {
    size_t klen = strlen(key);
    const unsigned char *p = d;
    const unsigned char *end = d + len;
    int found = 0;
    long long best = 0;
    while (p + klen < end) {
        p = find_mem(p, (size_t)(end - p), key);
        if (!p) break;
        const unsigned char *after = p + klen;
        if (after < end && is_delim(*after)) {
            const unsigned char *q = after;
            while (q < end && is_ws(*q)) q++;
            char *ep = NULL;
            long long v = strtoll((const char *)q, &ep, 10);
            if (ep != (char *)q) {
                if (!found || v > best) best = v;
                found = 1;
            }
        }
        p += klen;
    }
    if (found) *out = best;
    return found;
}

static int dict_name_is(const unsigned char *d, size_t len, const char *key,
                        const char *name) {
    const unsigned char *p = dict_key(d, len, key);
    if (!p) return 0;
    const unsigned char *end = d + len;
    while (p < end && is_ws(*p)) p++;
    if (p >= end || *p != '/') return 0;
    p++;
    size_t nlen = strlen(name);
    return (size_t)(end - p) >= nlen && memcmp(p, name, nlen) == 0;
}

/* ------------------------------------------------------- encryption params */

static int parse_encrypt_dict(const unsigned char *d, size_t len, enc_t *e) {
    if (!dict_name_is(d, len, "/Filter", "Standard")) return 0;

    long long v;
    e->V = dict_int(d, len, "/V", &v) ? (int)v : 0;
    if (!dict_int(d, len, "/R", &v)) return 0;
    e->R = (int)v;
    if (!dict_int_max(d, len, "/Length", &v)) v = (e->R >= 4) ? 128 : 40;
    /* Crypt filter dictionaries give the length in bytes. */
    if (v > 0 && v < 40) v *= 8;
    e->key_bits = (int)v;
    if (!dict_int(d, len, "/P", &v)) return 0;
    e->P = v;

    e->encrypt_metadata = 1;
    const unsigned char *em = dict_key(d, len, "/EncryptMetadata");
    if (em) {
        const unsigned char *q = em;
        const unsigned char *end = d + len;
        while (q < end && is_ws(*q)) q++;
        if (q + 5 <= end && memcmp(q, "false", 5) == 0) e->encrypt_metadata = 0;
    }

    const unsigned char *p = dict_key(d, len, "/O");
    if (!p) return 0;
    e->O_len = parse_pdf_string(&p, d + len, e->O, (int)sizeof e->O);
    p = dict_key(d, len, "/U");
    if (!p) return 0;
    e->U_len = parse_pdf_string(&p, d + len, e->U, (int)sizeof e->U);
    return e->O_len > 0 && e->U_len > 0;
}

static int parse_pdf(const file_t *file, enc_t *e) {
    const unsigned char *buf = file->buf;
    size_t len = file->len;
    memset(e, 0, sizeof *e);

    /* /Encrypt: indirect reference or inline dictionary (last one wins). */
    const unsigned char *p = buf, *hit = NULL;
    while ((p = find_mem(p, (size_t)(buf + len - p), "/Encrypt")) != NULL) {
        hit = p;
        p++;
    }
    if (!hit) return 0;

    const unsigned char *q = hit + 8;
    const unsigned char *end = buf + len;
    while (q < end && is_ws(*q)) q++;

    const unsigned char *dict = NULL;
    size_t dict_len = 0;
    if (*q == '<' && q + 1 < end && q[1] == '<') {
        dict = q;
        dict_len = (size_t)(end - q);
    } else if (*q >= '0' && *q <= '9') {
        char *ep = NULL;
        long num = strtol((const char *)q, &ep, 10);
        char needle[64];
        snprintf(needle, sizeof needle, "%ld 0 obj", num);
        const unsigned char *obj = find_mem(buf, len, needle);
        if (!obj) return 0;
        const unsigned char *start = find_mem(obj, (size_t)(end - obj), "<<");
        if (!start) return 0;
        dict = start;
        dict_len = (size_t)(end - start);
    } else {
        return 0;
    }
    if (!parse_encrypt_dict(dict, dict_len, e)) return 0;

    /* trailer /ID[0]; the last valid array wins (incremental updates). */
    p = buf;
    while ((p = find_mem(p, (size_t)(end - p), "/ID")) != NULL) {
        const unsigned char *a = p + 3;
        while (a < end && is_ws(*a)) a++;
        if (a < end && *a == '[') {
            a++;
            unsigned char tmp[64];
            const unsigned char *tp = a;
            int n = parse_pdf_string(&tp, end, tmp, (int)sizeof tmp);
            if (n > 0) {
                if (n > (int)sizeof e->id) n = (int)sizeof e->id;
                memcpy(e->id, tmp, (size_t)n);
                e->id_len = n;
            }
        }
        p++;
    }
    return 1;
}

/* -------------------------------------------------- password verification */

static inline void rc4(const unsigned char *key, int keylen,
                       const unsigned char *in, unsigned char *out, int n) {
    unsigned char S[256];
    int i, j = 0;
    for (i = 0; i < 256; i++) S[i] = (unsigned char)i;
    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % keylen]) & 0xFF;
        unsigned char t = S[i];
        S[i] = S[j];
        S[j] = t;
    }
    i = j = 0;
    for (int k = 0; k < n; k++) {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        unsigned char t = S[i];
        S[i] = S[j];
        S[j] = t;
        out[k] = in[k] ^ S[(S[i] + S[j]) & 0xFF];
    }
}

static int v4_key_len(const enc_t *e) {
    int klen = e->key_bits / 8;
    if (klen < 5) klen = 5;
    if (klen > 16) klen = 16;
    return klen;
}

/* ISO 32000-1, Algorithm 2 */
static void v4_encryption_key(const unsigned char *pw, int pwlen, const enc_t *e,
                              unsigned char key[16]) {
    unsigned char padded[32], digest[16];
    int n = pwlen > 32 ? 32 : pwlen;
    memcpy(padded, pw, (size_t)n);
    if (n < 32) memcpy(padded + n, PAD, (size_t)(32 - n));

    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, padded, 32);
    MD5_Update(&ctx, e->O, (size_t)e->O_len);                        /* (c) */
    unsigned long long p = (unsigned long long)e->P & 0xFFFFFFFFULL;
    unsigned char pbuf[4] = {(unsigned char)p, (unsigned char)(p >> 8),
                             (unsigned char)(p >> 16), (unsigned char)(p >> 24)};
    MD5_Update(&ctx, pbuf, 4);                                       /* (d) */
    MD5_Update(&ctx, e->id, (size_t)e->id_len);                      /* (e) */
    if (e->R >= 4 && !e->encrypt_metadata) {
        static const unsigned char ff[4] = {0xFF, 0xFF, 0xFF, 0xFF};
        MD5_Update(&ctx, ff, 4);                                     /* (f) */
    }
    MD5_Final(digest, &ctx);

    int klen = v4_key_len(e);
    for (int i = 0; i < 50; i++) {                                   /* (h) */
        MD5_Init(&ctx);
        MD5_Update(&ctx, digest, (size_t)klen);
        MD5_Final(digest, &ctx);
    }
    memset(key, 0, 16);
    memcpy(key, digest, (size_t)klen);
}

/* ISO 32000-1, Algorithm 4 (R2) and Algorithm 5 (R3+), as used by Algorithm 6 */
static int check_v4(const unsigned char *pw, int pwlen, const enc_t *e) {
    unsigned char key[16], digest[16], out[16];
    int klen = v4_key_len(e);
    v4_encryption_key(pw, pwlen, e, key);

    if (e->R <= 2) {
        rc4(key, klen, PAD, out, 16);
        return memcmp(out, e->U, 16) == 0;
    }

    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, PAD, 32);
    MD5_Update(&ctx, e->id, (size_t)e->id_len);
    MD5_Final(digest, &ctx);

    rc4(key, klen, digest, out, 16);
    for (int i = 1; i <= 19; i++) {
        unsigned char k2[16], tmp[16];
        for (int b = 0; b < 16; b++) k2[b] = key[b] ^ (unsigned char)i;
        rc4(k2, klen, out, tmp, 16);
        memcpy(out, tmp, 16);
    }
    return memcmp(out, e->U, 16) == 0;
}

/* ISO 32000-2, Algorithm 2.B */
static void hash_2b(const unsigned char *pw, int pwlen, const unsigned char *salt,
                    int saltlen, const unsigned char *udata, int udatalen, int R,
                    unsigned char out[32]) {
    static __thread unsigned char k1[16384], enc[16384];
    unsigned char K[64];
    int klen;

    SHA256_CTX sctx;
    SHA256_Init(&sctx);
    SHA256_Update(&sctx, pw, (size_t)pwlen);
    SHA256_Update(&sctx, salt, (size_t)saltlen);
    if (udatalen) SHA256_Update(&sctx, udata, (size_t)udatalen);
    SHA256_Final(K, &sctx);
    klen = 32;

    if (R == 5) {
        memcpy(out, K, 32);
        return;
    }

    int i = 0, elast = 0;
    while (i < 64 || elast > i - 32) {
        size_t unit = (size_t)pwlen + (size_t)klen + (size_t)udatalen;
        for (int r = 0; r < 64; r++) {
            unsigned char *d = k1 + (size_t)r * unit;
            memcpy(d, pw, (size_t)pwlen);
            memcpy(d + pwlen, K, (size_t)klen);
            if (udatalen) memcpy(d + pwlen + klen, udata, (size_t)udatalen);
        }
        size_t total = unit * 64;
        if (total > sizeof k1) die("internal buffer overflow");

        AES_KEY aes;
        unsigned char iv[16];
        AES_set_encrypt_key(K, 128, &aes);
        memcpy(iv, K + 16, 16);
        AES_cbc_encrypt(k1, enc, total, &aes, iv, AES_ENCRYPT);

        int m = 0;
        for (int b = 0; b < 16; b++) m += enc[b];
        m %= 3;
        if (m == 0) {
            SHA256(enc, total, K);
            klen = 32;
        } else if (m == 1) {
            SHA384(enc, total, K);
            klen = 48;
        } else {
            SHA512(enc, total, K);
            klen = 64;
        }
        elast = enc[total - 1];
        i++;
    }
    memcpy(out, K, 32);
}

/* U = hash(pw, validation salt) || validation salt || key salt */
static int check_v5(const unsigned char *pw, int pwlen, const enc_t *e) {
    unsigned char hash[32];
    if (e->U_len < 48) return 0;
    hash_2b(pw, pwlen, e->U + 32, 8, NULL, 0, e->R, hash);
    return memcmp(hash, e->U, 32) == 0;
}

static int check_password(const unsigned char *pw, int pwlen, const enc_t *e) {
    if (e->R <= 4) return check_v4(pw, pwlen, e);
    if (e->R <= 6) return check_v5(pw, pwlen, e);
    die("unsupported security revision R=%d", e->R);
    return 0;
}

/* ---------------------------------------------------------- candidate scan */

static void record_found(const unsigned char *pw, int len) {
    if (len > (int)sizeof g_password - 1) len = (int)sizeof g_password - 1;
    memcpy(g_password, pw, (size_t)len);
    g_password[len] = 0;
    g_found = 1;
}

typedef struct {
    unsigned long long start, end;
    int len;
    const unsigned char *charset;
    int ncharset;
    const enc_t *enc;
} job_t;

static void *scan_worker(void *arg) {
    job_t *job = arg;
    unsigned char pw[64];
    unsigned long long done = 0;
    for (unsigned long long i = job->start; i < job->end; i++) {
        if (g_found) break;
        unsigned long long v = i;
        for (int b = job->len - 1; b >= 0; b--) {
            pw[b] = job->charset[v % (unsigned long long)job->ncharset];
            v /= (unsigned long long)job->ncharset;
        }
        if (check_password(pw, job->len, job->enc)) {
            record_found(pw, job->len);
            break;
        }
        if ((++done & 0xFFF) == 0) g_done += 4096;
    }
    g_done += done & 0xFFF;
    return NULL;
}

static void *progress_worker(void *arg) {
    (void)arg;
    while (g_progress_on && !g_found) {
        sleep_ms(500);
        unsigned long long d = g_done;
        double el = now_sec() - g_t0;
        double rate = el > 0 ? (double)d / el : 0;
        fprintf(stderr, "\r  %llu/%llu  %.0f/s  %.1fs", d, g_total, rate, el);
        fflush(stderr);
    }
    return NULL;
}

static int brute_force(const enc_t *e, int minlen, int maxlen) {
    int ncharset = (int)strlen(g_charset);
    if (ncharset < 1) die("empty charset");

    unsigned long long total = 0;
    for (int len = minlen; len <= maxlen; len++) {
        unsigned long long t = 1;
        for (int i = 0; i < len; i++) {
            if (t > 0xFFFFFFFFFFFFULL / (unsigned long long)ncharset)
                die("search space too large; lower --max");
            t *= (unsigned long long)ncharset;
        }
        total += t;
    }
    g_total = total;
    g_t0 = now_sec();

    int nthreads = g_threads;
    if (nthreads <= 0) nthreads = cpu_count();
    if (nthreads > 256) nthreads = 256;

    if (g_verbose) {
        fprintf(stderr,
                "pdfotp " VERSION ": /R %d /V %d, %d-bit key, %d threads\n"
                "  charset \"%s\", lengths %d-%d, %llu candidates\n",
                e->R, e->V, e->key_bits, nthreads, g_charset, minlen, maxlen,
                total);
    }

    pthread_t monitor;
    g_progress_on = g_verbose && stderr_is_tty();
    if (g_progress_on) pthread_create(&monitor, NULL, progress_worker, NULL);

    for (int len = minlen; len <= maxlen && !g_found; len++) {
        unsigned long long n = 1;
        for (int i = 0; i < len; i++) n *= (unsigned long long)ncharset;
        if (n == 0) continue;
        unsigned long long chunk = n / (unsigned long long)nthreads + 1;

        pthread_t th[256];
        job_t jobs[256];
        int started = 0;
        for (int t = 0; t < nthreads; t++) {
            unsigned long long start = (unsigned long long)t * chunk;
            if (start >= n) break;
            unsigned long long stop = start + chunk;
            if (stop > n) stop = n;
            jobs[t].start = start;
            jobs[t].end = stop;
            jobs[t].len = len;
            jobs[t].charset = (const unsigned char *)g_charset;
            jobs[t].ncharset = ncharset;
            jobs[t].enc = e;
            if (pthread_create(&th[t], NULL, scan_worker, &jobs[t]) != 0)
                die("cannot create thread");
            started++;
        }
        for (int t = 0; t < started; t++) pthread_join(th[t], NULL);
    }

    g_progress_on = 0;
    if (g_verbose && stderr_is_tty()) {
        pthread_join(monitor, NULL);
        fprintf(stderr, "\n");
    }
    return g_found;
}

static int wordlist(const enc_t *e, const char *path) {
    int from_stdin = strcmp(path, "-") == 0;
    FILE *f = from_stdin ? stdin : fopen(path, "r");
    if (!f) die("cannot open %s: %s", path, strerror(errno));
    char line[1024];
    unsigned long long n = 0;
    while (fgets(line, sizeof line, f)) {
        size_t l = strcspn(line, "\r\n");
        line[l] = 0;
        if (!l) continue;
        n++;
        if (check_password((const unsigned char *)line, (int)l, e)) {
            record_found((const unsigned char *)line, (int)l);
            break;
        }
    }
    if (!from_stdin) fclose(f);
    if (g_verbose) fprintf(stderr, "  tried %llu wordlist entries\n", n);
    return g_found;
}

/* ------------------------------------------------------------------- main */

static void usage(FILE *out) {
    fprintf(out,
            "pdfotp " VERSION " - recover a short password from a PDF you may open\n"
            "\n"
            "Usage: pdfotp <file.pdf> [options]\n"
            "       pdfotp - [options]        read the PDF from stdin\n"
            "\n"
            "Options:\n"
            "  -c, --charset <chars>  characters to try (default 0123456789)\n"
            "  -m, --min <n>          shortest password length (default 1)\n"
            "  -M, --max <n>          longest password length  (default 8)\n"
            "  -w, --wordlist <file>  try one candidate per line instead\n"
            "  -t, --threads <n>      worker threads (default: all cores)\n"
            "      --check <pass>     test a single password and exit\n"
            "  -q, --quiet            no progress output\n"
            "  -h, --help             this text\n"
            "  -V, --version          print version\n"
            "\n"
            "Exit status: 0 password found, 1 not found, 2 error.\n"
            "\n"
            "Passwords are verified locally, exactly as a PDF reader does it:\n"
            "no server, no attempt counter, no rate limit. Use this only on\n"
            "documents you own or are authorised to open.\n");
}

int main(int argc, char **argv) {
    const char *path = NULL, *wlist = NULL, *single = NULL;
    int minlen = 1, maxlen = 8;

#ifdef _WIN32
    /* "-" means raw PDF bytes on stdin, not text-mode translation. */
    _setmode(_fileno(stdin), _O_BINARY);
#endif

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage(stdout);
            return 0;
        } else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("pdfotp %s\n", VERSION);
            return 0;
        } else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) {
            g_verbose = 0;
        } else if ((!strcmp(a, "-c") || !strcmp(a, "--charset")) && i + 1 < argc) {
            g_charset = argv[++i];
        } else if ((!strcmp(a, "-m") || !strcmp(a, "--min")) && i + 1 < argc) {
            minlen = atoi(argv[++i]);
        } else if ((!strcmp(a, "-M") || !strcmp(a, "--max")) && i + 1 < argc) {
            maxlen = atoi(argv[++i]);
        } else if ((!strcmp(a, "-w") || !strcmp(a, "--wordlist")) && i + 1 < argc) {
            wlist = argv[++i];
        } else if ((!strcmp(a, "-t") || !strcmp(a, "--threads")) && i + 1 < argc) {
            g_threads = atoi(argv[++i]);
        } else if (!strcmp(a, "--check") && i + 1 < argc) {
            single = argv[++i];
        } else if (a[0] == '-' && a[1]) {
            die("unknown option %s (try --help)", a);
        } else if (!path) {
            path = a;
        } else {
            die("unexpected argument %s", a);
        }
    }
    if (!path) {
        usage(stderr);
        return 2;
    }
    if (minlen < 1 || maxlen < minlen || maxlen > 32) die("bad length range");
    if (!g_charset[0]) die("empty charset");

    file_t file = read_file(path);
    enc_t e;
    if (!find_mem(file.buf, file.len, "/Encrypt")) {
        fprintf(stderr, "pdfotp: %s is not encrypted\n",
                strcmp(path, "-") ? path : "stdin");
        return 2;
    }
    if (!parse_pdf(&file, &e)) {
        fprintf(stderr, "pdfotp: cannot parse the encryption dictionary "
                        "(unsupported security handler or damaged file)\n");
        return 2;
    }
    if (g_verbose) {
        fprintf(stderr, "pdfotp " VERSION ": %s, /R %d /V %d, %d-bit\n",
                strcmp(path, "-") ? path : "stdin", e.R, e.V, e.key_bits);
    }

    if (single) {
        if (check_password((const unsigned char *)single, (int)strlen(single), &e)) {
            printf("%s\n", single);
            return 0;
        }
        fprintf(stderr, "pdfotp: password does not match\n");
        return 1;
    }

    if (check_password((const unsigned char *)"", 0, &e)) {
        fprintf(stderr, "pdfotp: this document opens with no password at all\n");
        return 0;
    }

    int ok = wlist ? wordlist(&e, wlist) : brute_force(&e, minlen, maxlen);
    if (ok) {
        printf("%s\n", g_password);
        return 0;
    }
    if (g_verbose) fprintf(stderr, "pdfotp: no password in the searched space\n");
    return 1;
}
