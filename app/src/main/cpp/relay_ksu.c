#define _GNU_SOURCE
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>

#define PAGE_SIZE        4096
#define DATA_OFFSET      64
#define FLAG_X1_DATA     (1u << 1)
#define PROTO_STATUS_OFF 60
#define PROTO_STATUS_OK  0xD1
#define SOCKET_NAME      "dfi_init"

#define AT_FDCWD_MY            ((uint64_t)(int64_t)(-100))
#define SYS_openat_arm64       56
#define SYS_close_arm64        57
#define SYS_finit_module_arm64 273

static void pack_u64(uint8_t *b, uint64_t v) {
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t unpack_u64(const uint8_t *b) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)b[i]) << (8 * i);
    return v;
}

static int connect_dfi(void) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, SOCKET_NAME, sizeof(SOCKET_NAME) - 1);
    socklen_t len = (socklen_t)(2 + 1 + sizeof(SOCKET_NAME) - 1);
    if (connect(s, (struct sockaddr *)&addr, len) < 0) {
        close(s);
        return -1;
    }
    return s;
}

static int64_t send_sys(int sock, uint64_t nr,
                        uint64_t x0, uint64_t x1, uint64_t x2,
                        uint64_t x3, uint64_t x4, uint64_t x5,
                        uint32_t flags, const void *data, size_t data_len) {
    uint8_t page[PAGE_SIZE];
    memset(page, 0, sizeof(page));
    pack_u64(page + 0, nr);
    pack_u64(page + 8, x0);
    pack_u64(page + 16, x1);
    pack_u64(page + 24, x2);
    pack_u64(page + 32, x3);
    pack_u64(page + 40, x4);
    pack_u64(page + 48, x5);
    memcpy(page + 56, &flags, 4);
    if (data && data_len > 0) {
        if (data_len > PAGE_SIZE - DATA_OFFSET) data_len = PAGE_SIZE - DATA_OFFSET;
        memcpy(page + DATA_OFFSET, data, data_len);
    }
    size_t sent = 0;
    while (sent < PAGE_SIZE) {
        ssize_t w = write(sock, page + sent, PAGE_SIZE - sent);
        if (w <= 0) return INT64_MIN;
        sent += (size_t)w;
    }
    uint8_t resp[PAGE_SIZE];
    size_t got = 0;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    int sel = select(sock + 1, &rfds, NULL, NULL, &tv);
    if (sel <= 0) return INT64_MIN;
    while (got < PAGE_SIZE) {
        ssize_t r = read(sock, resp + got, PAGE_SIZE - got);
        if (r <= 0) return INT64_MIN;
        got += (size_t)r;
    }
    if (resp[PROTO_STATUS_OFF] != PROTO_STATUS_OK) return INT64_MIN;
    return (int64_t)unpack_u64(resp);
}

JNIEXPORT jboolean JNICALL
Java_com_example_dirtyclone_AutoRoot_nativeRelayFinitModule(
    JNIEnv *env, jclass clazz, jstring jKoPath, jstring jParams) {
    (void)clazz;
    const char *ko_path = (*env)->GetStringUTFChars(env, jKoPath, NULL);
    const char *params  = (*env)->GetStringUTFChars(env, jParams, NULL);
    if (!ko_path) return JNI_FALSE;
    if (!params) params = "";

    int sock = connect_dfi();
    if (sock < 0) {
        (*env)->ReleaseStringUTFChars(env, jKoPath, ko_path);
        if (params) (*env)->ReleaseStringUTFChars(env, jParams, params);
        return JNI_FALSE;
    }

    uint8_t dbuf[PAGE_SIZE - DATA_OFFSET];
    memset(dbuf, 0, sizeof(dbuf));
    size_t plen = strlen(ko_path) + 1;
    if (plen > sizeof(dbuf)) {
        close(sock);
        (*env)->ReleaseStringUTFChars(env, jKoPath, ko_path);
        if (params) (*env)->ReleaseStringUTFChars(env, jParams, params);
        return JNI_FALSE;
    }
    memcpy(dbuf, ko_path, plen);

    int64_t fd = send_sys(sock, SYS_openat_arm64,
                          AT_FDCWD_MY, 0, (uint64_t)(O_RDONLY | O_CLOEXEC),
                          0, 0, 0,
                          FLAG_X1_DATA, dbuf, plen);
    if (fd < 0) {
        close(sock);
        (*env)->ReleaseStringUTFChars(env, jKoPath, ko_path);
        if (params) (*env)->ReleaseStringUTFChars(env, jParams, params);
        return JNI_FALSE;
    }

    memset(dbuf, 0, sizeof(dbuf));
    size_t parlen = strlen(params) + 1;
    if (parlen > sizeof(dbuf)) parlen = sizeof(dbuf) - 1;
    memcpy(dbuf, params, parlen);

    int64_t rc = send_sys(sock, SYS_finit_module_arm64,
                          (uint64_t)fd, 0, 0,
                          0, 0, 0,
                          FLAG_X1_DATA, dbuf, parlen);

    send_sys(sock, SYS_close_arm64, (uint64_t)fd, 0, 0, 0, 0, 0, 0, NULL, 0);
    close(sock);
    (*env)->ReleaseStringUTFChars(env, jKoPath, ko_path);
    if (params) (*env)->ReleaseStringUTFChars(env, jParams, params);

    return (rc == 0) ? JNI_TRUE : JNI_FALSE;
}
