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

// ── GlossHook API (dari libSAMP_ORIG.so) ─────────────────────
// GlossHookByName: libName, symName, newFunc, origFunc(nullable)
typedef void* (*GlossHookByName_t)(const char* libName,
                                    const char* symName,
                                    void*       newFunc,
                                    void*       origFunc);
static GlossHookByName_t pGlossHookByName = nullptr;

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

// ── Original pointers ─────────────────────────────────────────
static int (*orig_DecodeUrl)(const char*, int, char*, word32*,
                              char*, word32*)                   = nullptr;
static int (*orig_TcpConnect)(void*, char*, unsigned short, int)= nullptr;
static int (*orig_HttpBuild)(const char*, const char*, int,
                              unsigned char*, int*)             = nullptr;
static int (*orig_HttpResponse)(void*, char**, int*,
                                unsigned char*, int*, int*)     = nullptr;

// ── Hooks ─────────────────────────────────────────────────────
static int hooked_DecodeUrl(const char* url, int urlSz,
                             char* outHost, word32* outHostSz,
                             char* outPath, word32* outPathSz) {
    char entry[512];
    char urlBuf[256] = "(null)";
    if (url && urlSz > 0)
        snprintf(urlBuf, sizeof(urlBuf), "%.*s",
            urlSz < 255 ? urlSz : 255, url);
    snprintf(entry, sizeof(entry), "[%s] URL: %s", ts(), urlBuf);
    writeLine(entry);

    int ret = orig_DecodeUrl(url, urlSz, outHost, outHostSz, outPath, outPathSz);

    if (ret == 0 && outHost && outHostSz && *outHostSz > 0) {
        char host[128] = {0}, path[200] = {0};
        strncpy(host, outHost, *outHostSz < 127 ? *outHostSz : 127);
        if (outPath && outPathSz && *outPathSz > 0)
            strncpy(path, outPath, *outPathSz < 199 ? *outPathSz : 199);
        snprintf(entry, sizeof(entry), "[%s]  ↳ host=%s path=%s",
            ts(), host, path);
        writeLine(entry);
    }
    return ret;
}

static int hooked_TcpConnect(void* ssl, char* host,
                              unsigned short port, int to_sec) {
    char entry[256];
    snprintf(entry, sizeof(entry), "[%s] TCP → %s:%d",
        ts(), host ? host : "?", port);
    writeLine(entry);
    return orig_TcpConnect(ssl, host, port, to_sec);
}

static int hooked_HttpBuild(const char* domain, const char* path,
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

static int hooked_HttpResponse(void* ctx, char** hdr, int* hdrSz,
                                unsigned char* buf, int* bufSz, int* stop) {
    int ret = orig_HttpResponse(ctx, hdr, hdrSz, buf, bufSz, stop);
    char entry[256];
    if (hdr && *hdr && hdrSz && *hdrSz > 0) {
        char h[128] = {0};
        strncpy(h, *hdr, *hdrSz < 127 ? *hdrSz : 127);
        char* nl = strchr(h, '\r'); if (nl) *nl = 0;
        snprintf(entry, sizeof(entry), "[%s] RESPONSE: %s", ts(), h);
    } else {
        snprintf(entry, sizeof(entry), "[%s] RESPONSE: (ret=%d)", ts(), ret);
    }
    writeLine(entry);
    return ret;
}

// ── Init ──────────────────────────────────────────────────────
__attribute__((constructor))
static void onLoad() {
    writeLine("=== TrafficSniffer START ===");

    // Ambil orig pointers via dlsym DULU sebelum hook
    void* aml = dlopen("libAML.so", RTLD_NOLOAD | RTLD_GLOBAL);
    if (!aml) { writeLine("[Init] libAML.so tidak ditemukan!"); return; }

    orig_DecodeUrl    = (decltype(orig_DecodeUrl))
                        dlsym(aml, "wolfIO_DecodeUrl");
    orig_TcpConnect   = (decltype(orig_TcpConnect))
                        dlsym(aml, "wolfIO_TcpConnect");
    orig_HttpBuild    = (decltype(orig_HttpBuild))
                        dlsym(aml, "wolfIO_HttpBuildRequest_ex");
    orig_HttpResponse = (decltype(orig_HttpResponse))
                        dlsym(aml, "wolfIO_HttpProcessResponse");

    char buf2[256];
    snprintf(buf2, sizeof(buf2), "[Init] orig: DecodeUrl=%p TcpConnect=%p",
        (void*)orig_DecodeUrl, (void*)orig_TcpConnect);
    writeLine(buf2);

    if (!orig_DecodeUrl || !orig_TcpConnect) {
        writeLine("[Init] dlsym GAGAL!"); return;
    }

    // Tunggu libSAMP_ORIG load
    void* sampOrig = nullptr;
    for (int i = 0; i < 50 && !sampOrig; i++) {
        sampOrig = dlopen("libSAMP_ORIG.so", RTLD_NOLOAD | RTLD_GLOBAL);
        if (!sampOrig) usleep(200000);
    }
    if (!sampOrig) { writeLine("[Init] libSAMP_ORIG.so tidak ditemukan!"); return; }

    pGlossHookByName = (GlossHookByName_t)dlsym(sampOrig, "GlossHookByName");
    if (!pGlossHookByName) {
        writeLine("[Init] GlossHookByName tidak ditemukan!"); return;
    }
    writeLine("[Init] GlossHookByName OK");

    // Hook: pass nullptr untuk origFunc karena kita sudah punya via dlsym
    struct { const char* name; void* hook; } hooks[] = {
        { "wolfIO_DecodeUrl",            (void*)hooked_DecodeUrl    },
        { "wolfIO_TcpConnect",           (void*)hooked_TcpConnect   },
        { "wolfIO_HttpBuildRequest_ex",  (void*)hooked_HttpBuild    },
        { "wolfIO_HttpProcessResponse",  (void*)hooked_HttpResponse },
    };

    for (auto& h : hooks) {
        void* result = pGlossHookByName("libAML.so", h.name, h.hook, nullptr);
        char buf[128];
        snprintf(buf, sizeof(buf), "[Hook] %-35s → %s",
            h.name, result ? "OK" : "FAIL");
        writeLine(buf);
    }

    writeLine("[Init] TrafficSniffer siap!");
    writeLine("[Info] Output: /sdcard/traffic.log");
}
