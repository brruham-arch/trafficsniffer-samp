#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>

#define TAG "TrafficSniffer"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define word32 unsigned int

// ── Log ───────────────────────────────────────────────────────
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;

static void writeLine(const char* msg) {
    pthread_mutex_lock(&g_mutex);
    FILE* f = fopen("/sdcard/traffic.log", "a");
    if (f) { fprintf(f, "%s\n", msg); fclose(f); }
    pthread_mutex_unlock(&g_mutex);
    LOGI("%s", msg);
}

static const char* ts() {
    static char buf[16];
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%H:%M:%S", t);
    return buf;
}

// ── Original pointers — via dlsym ────────────────────────────
static int (*orig_DecodeUrl)(const char*, int, char*, word32*, char*, word32*) = nullptr;
static int (*orig_TcpConnect)(void*, char*, unsigned short, int)               = nullptr;
static int (*orig_HttpBuild)(const char*, const char*, int,
                              unsigned char*, int*)                             = nullptr;
static int (*orig_HttpResponse)(void*, char**, int*, unsigned char*,
                                int*, int*)                                     = nullptr;

// ── Hook: wolfIO_DecodeUrl ─────────────────────────────────────
int wolfIO_DecodeUrl(const char* url, int urlSz,
                     char* outHost, word32* outHostSz,
                     char* outPath, word32* outPathSz) {
    char entry[512];

    // Log URL sebelum diparsing
    char urlBuf[256] = "(null)";
    if (url && urlSz > 0)
        snprintf(urlBuf, sizeof(urlBuf), "%.*s", urlSz < 255 ? urlSz : 255, url);
    snprintf(entry, sizeof(entry), "[%s] URL: %s", ts(), urlBuf);
    writeLine(entry);

    int ret = orig_DecodeUrl(url, urlSz, outHost, outHostSz, outPath, outPathSz);

    // Log hasil decode
    if (ret == 0 && outHost && outHostSz && *outHostSz > 0) {
        char hostBuf[128] = {0}, pathBuf[200] = {0};
        strncpy(hostBuf, outHost, *outHostSz < 127 ? *outHostSz : 127);
        if (outPath && outPathSz && *outPathSz > 0)
            strncpy(pathBuf, outPath, *outPathSz < 199 ? *outPathSz : 199);
        snprintf(entry, sizeof(entry), "[%s]  ↳ host=%s path=%s", ts(), hostBuf, pathBuf);
        writeLine(entry);
    }
    return ret;
}

// ── Hook: wolfIO_TcpConnect ───────────────────────────────────
int wolfIO_TcpConnect(void* ssl, char* host, unsigned short port, int to_sec) {
    char entry[256];
    snprintf(entry, sizeof(entry), "[%s] TCP → %s:%d",
        ts(), host ? host : "?", port);
    writeLine(entry);
    return orig_TcpConnect(ssl, host, port, to_sec);
}

// ── Hook: wolfIO_HttpBuildRequest_ex ──────────────────────────
int wolfIO_HttpBuildRequest_ex(const char* domain, const char* path,
                                int reqSz, unsigned char* buf, int* bufSz) {
    char entry[512];
    snprintf(entry, sizeof(entry), "[%s] HTTP → %s%s (%d bytes)",
        ts(),
        domain ? domain : "?",
        path   ? path   : "/",
        reqSz);
    writeLine(entry);
    return orig_HttpBuild(domain, path, reqSz, buf, bufSz);
}

// ── Hook: wolfIO_HttpProcessResponse ──────────────────────────
int wolfIO_HttpProcessResponse(void* ctx, char** hdr, int* hdrSz,
                                unsigned char* buf, int* bufSz, int* stop) {
    int ret = orig_HttpResponse(ctx, hdr, hdrSz, buf, bufSz, stop);
    char entry[256];
    if (hdr && *hdr && hdrSz && *hdrSz > 0) {
        char hdrBuf[128] = {0};
        int len = *hdrSz < 127 ? *hdrSz : 127;
        strncpy(hdrBuf, *hdr, len);
        char* nl = strchr(hdrBuf, '\r');
        if (nl) *nl = 0;
        snprintf(entry, sizeof(entry), "[%s] RESPONSE: %s", ts(), hdrBuf);
    } else {
        snprintf(entry, sizeof(entry), "[%s] RESPONSE: (empty, ret=%d)", ts(), ret);
    }
    writeLine(entry);
    return ret;
}

// ── Init ──────────────────────────────────────────────────────
__attribute__((constructor))
static void onLoad() {
    writeLine("=== TrafficSniffer START ===");

    // Tunggu libAML load
    void* aml = nullptr;
    for (int i = 0; i < 40 && !aml; i++) {
        aml = dlopen("libAML.so", RTLD_NOLOAD | RTLD_GLOBAL);
        if (!aml) usleep(150000);
    }
    if (!aml) {
        writeLine("[Init] libAML.so tidak ditemukan!");
        return;
    }
    writeLine("[Init] libAML.so ditemukan");

    // Ambil original pointers via dlsym
    orig_DecodeUrl   = (decltype(orig_DecodeUrl))
                       dlsym(aml, "wolfIO_DecodeUrl");
    orig_TcpConnect  = (decltype(orig_TcpConnect))
                       dlsym(aml, "wolfIO_TcpConnect");
    orig_HttpBuild   = (decltype(orig_HttpBuild))
                       dlsym(aml, "wolfIO_HttpBuildRequest_ex");
    orig_HttpResponse= (decltype(orig_HttpResponse))
                       dlsym(aml, "wolfIO_HttpProcessResponse");

    char buf[128];
    snprintf(buf, sizeof(buf), "[Init] DecodeUrl=%p TcpConnect=%p",
        (void*)orig_DecodeUrl, (void*)orig_TcpConnect);
    writeLine(buf);

    if (!orig_DecodeUrl || !orig_TcpConnect) {
        writeLine("[Init] GAGAL dapat symbol! Tidak ada hook.");
        return;
    }

    writeLine("[Init] Semua symbol OK");
    writeLine("[Init] Output: /sdcard/traffic.log");
    writeLine("[Init] TrafficSniffer siap!");
}
