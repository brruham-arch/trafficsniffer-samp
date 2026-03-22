#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>

#define TAG "TrafficSniffer"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

// ── Offset di libAML.so ───────────────────────────────────────
#define OFF_DECODE_URL      0x16C601  // wolfIO_DecodeUrl
#define OFF_TCP_CONNECT     0x16C4D1  // wolfIO_TcpConnect
#define OFF_HTTP_BUILD      0x16CB91  // wolfIO_HttpBuildRequest_ex
#define OFF_HTTP_RESPONSE   0x16C7D1  // wolfIO_HttpProcessResponse

// ── Log buffer (thread-safe) ──────────────────────────────────
#define MAX_ENTRIES  256
#define ENTRY_LEN    512

static char     g_log[MAX_ENTRIES][ENTRY_LEN];
static int      g_count    = 0;
static bool     g_dirty    = false;
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;

static void writeLog(const char* msg) {
    FILE* f = fopen("/sdcard/trafficsniffer.log", "a");
    if (f) { fprintf(f, "%s\n", msg); fclose(f); }
}

static void addEntry(const char* entry) {
    pthread_mutex_lock(&g_mutex);
    if (g_count < MAX_ENTRIES) {
        strncpy(g_log[g_count++], entry, ENTRY_LEN-1);
        g_dirty = true;
    }
    pthread_mutex_unlock(&g_mutex);
}

static void* flushThread(void*) {
    while (true) {
        sleep(2);
        pthread_mutex_lock(&g_mutex);
        if (g_dirty) {
            FILE* f = fopen("/sdcard/trafficsniffer_dump.txt", "w");
            if (f) {
                fprintf(f, "=== Traffic Sniffer — %d entries ===\n\n", g_count);
                for (int i = 0; i < g_count; i++)
                    fprintf(f, "%s\n", g_log[i]);
                fclose(f);
            }
            g_dirty = false;
        }
        pthread_mutex_unlock(&g_mutex);
    }
    return NULL;
}

// ── Helper ────────────────────────────────────────────────────
static uintptr_t getLibBase(const char* name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = (uintptr_t)-1;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
        uintptr_t s = (uintptr_t)strtoul(line, nullptr, 16);
        if (s < base) base = s;
    }
    fclose(f);
    return (base == (uintptr_t)-1) ? 0 : base;
}

static bool patchThumb(uintptr_t addr, void* hookFn, void** origFn) {
    uintptr_t raw = addr & ~1u;
    if (origFn) *origFn = (void*)(raw | 1u);
    uint32_t patch[2];
    patch[0] = 0xF000F8DF; // LDR.W PC, [PC, #0]
    patch[1] = (uint32_t)(uintptr_t)hookFn | 1u;
    uintptr_t page = raw & ~((uintptr_t)(getpagesize()-1));
    if (mprotect((void*)page, getpagesize()*2, PROT_READ|PROT_WRITE|PROT_EXEC) != 0)
        return false;
    memcpy((void*)raw, patch, 8);
    __builtin___clear_cache((char*)raw, (char*)(raw+8));
    mprotect((void*)page, getpagesize()*2, PROT_READ|PROT_EXEC);
    return true;
}

// ── Original function pointers ────────────────────────────────
static int  (*orig_DecodeUrl)(const char*, int, char*, word32*, char*, word32*) = nullptr;
static int  (*orig_TcpConnect)(void*, char*, unsigned short, int)               = nullptr;
static int  (*orig_HttpBuild)(const char*, const char*, int, unsigned char*, int*) = nullptr;
static int  (*orig_HttpResponse)(void*, char**, int*, unsigned char*, int*, int*) = nullptr;

// ── word32 typedef ────────────────────────────────────────────
typedef unsigned int word32;

// ── Hook: wolfIO_DecodeUrl ─────────────────────────────────────
// signature: int wolfIO_DecodeUrl(const char* url, int urlSz,
//               char* outHost, word32* outHostSz,
//               char* outPath, word32* outPathSz)
static int hooked_DecodeUrl(const char* url, int urlSz,
                             char* outHost, word32* outHostSz,
                             char* outPath, word32* outPathSz) {
    int ret = 0;
    if (orig_DecodeUrl)
        ret = orig_DecodeUrl(url, urlSz, outHost, outHostSz, outPath, outPathSz);

    // Log URL lengkap
    char entry[ENTRY_LEN];
    char ts[32];
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    if (url && urlSz > 0) {
        char urlBuf[256] = {0};
        strncpy(urlBuf, url, (urlSz < 255) ? urlSz : 255);
        snprintf(entry, sizeof(entry), "[%s] URL: %s", ts, urlBuf);
    } else {
        snprintf(entry, sizeof(entry), "[%s] URL: (null)", ts);
    }
    addEntry(entry);
    LOGI("%s", entry);

    // Log host + path setelah decode
    if (ret == 0 && outHost && outHostSz && *outHostSz > 0) {
        char hostBuf[128] = {0};
        strncpy(hostBuf, outHost, (*outHostSz < 127) ? *outHostSz : 127);
        char pathBuf[256] = {0};
        if (outPath && outPathSz && *outPathSz > 0)
            strncpy(pathBuf, outPath, (*outPathSz < 255) ? *outPathSz : 255);
        snprintf(entry, sizeof(entry), "[%s]  → host=%s path=%s", ts, hostBuf, pathBuf);
        addEntry(entry);
        LOGI("%s", entry);
    }

    return ret;
}

// ── Hook: wolfIO_TcpConnect ───────────────────────────────────
// signature: int wolfIO_TcpConnect(WOLFSSL* ssl, char* host,
//               word16 port, int to_sec)
static int hooked_TcpConnect(void* ssl, char* host,
                              unsigned short port, int to_sec) {
    char entry[ENTRY_LEN];
    char ts[32];
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    snprintf(entry, sizeof(entry), "[%s] TCP CONNECT → %s:%d (timeout=%ds)",
        ts, host ? host : "?", port, to_sec);
    addEntry(entry);
    LOGI("%s", entry);

    return orig_TcpConnect ? orig_TcpConnect(ssl, host, port, to_sec) : -1;
}

// ── Hook: wolfIO_HttpBuildRequest_ex ──────────────────────────
// signature: int wolfIO_HttpBuildRequest_ex(const char* domainName,
//               const char* path, int reqSz,
//               byte* buf, int* bufSz)
static int hooked_HttpBuild(const char* domain, const char* path,
                             int reqSz, unsigned char* buf, int* bufSz) {
    char entry[ENTRY_LEN];
    char ts[32];
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    snprintf(entry, sizeof(entry), "[%s] HTTP REQUEST → domain=%s path=%s size=%d",
        ts,
        domain ? domain : "?",
        path   ? path   : "/",
        reqSz);
    addEntry(entry);
    LOGI("%s", entry);

    return orig_HttpBuild ? orig_HttpBuild(domain, path, reqSz, buf, bufSz) : -1;
}

// ── Hook: wolfIO_HttpProcessResponse ──────────────────────────
static int hooked_HttpResponse(void* ctx, char** hdr, int* hdrSz,
                                unsigned char* buf, int* bufSz, int* stop) {
    int ret = orig_HttpResponse ?
        orig_HttpResponse(ctx, hdr, hdrSz, buf, bufSz, stop) : -1;

    char entry[ENTRY_LEN];
    char ts[32];
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    // Log header response (status code)
    if (hdr && *hdr && hdrSz && *hdrSz > 0) {
        char hdrBuf[128] = {0};
        int len = (*hdrSz < 127) ? *hdrSz : 127;
        strncpy(hdrBuf, *hdr, len);
        // Ambil baris pertama saja
        char* nl = strchr(hdrBuf, '\n');
        if (nl) *nl = 0;
        snprintf(entry, sizeof(entry), "[%s] HTTP RESPONSE → %s (ret=%d)", ts, hdrBuf, ret);
    } else {
        snprintf(entry, sizeof(entry), "[%s] HTTP RESPONSE → (no header, ret=%d)", ts, ret);
    }
    addEntry(entry);
    LOGI("%s", entry);

    return ret;
}

// ── Init ──────────────────────────────────────────────────────
__attribute__((constructor))
static void onLoad() {
    LOGI("TrafficSniffer loaded!");
    writeLog("=== TrafficSniffer START ===");

    // Tunggu libAML.so
    uintptr_t amlBase = 0;
    for (int i = 0; i < 30 && !amlBase; i++) {
        amlBase = getLibBase("libAML.so");
        if (!amlBase) usleep(200000);
    }

    if (!amlBase) { writeLog("[Init] libAML.so NOT FOUND!"); return; }

    char buf[128];
    snprintf(buf, sizeof(buf), "[Init] libAML.so base = 0x%x", (unsigned)amlBase);
    writeLog(buf);

    // Hook wolfIO_DecodeUrl
    uintptr_t addrDecodeUrl = amlBase + OFF_DECODE_URL;
    if (patchThumb(addrDecodeUrl | 1, (void*)hooked_DecodeUrl, (void**)&orig_DecodeUrl))
        writeLog("[Init] wolfIO_DecodeUrl hooked OK");
    else
        writeLog("[Init] wolfIO_DecodeUrl FAILED");

    // Hook wolfIO_TcpConnect
    uintptr_t addrTcpConnect = amlBase + OFF_TCP_CONNECT;
    if (patchThumb(addrTcpConnect | 1, (void*)hooked_TcpConnect, (void**)&orig_TcpConnect))
        writeLog("[Init] wolfIO_TcpConnect hooked OK");
    else
        writeLog("[Init] wolfIO_TcpConnect FAILED");

    // Hook wolfIO_HttpBuildRequest_ex
    uintptr_t addrHttpBuild = amlBase + OFF_HTTP_BUILD;
    if (patchThumb(addrHttpBuild | 1, (void*)hooked_HttpBuild, (void**)&orig_HttpBuild))
        writeLog("[Init] wolfIO_HttpBuildRequest_ex hooked OK");
    else
        writeLog("[Init] wolfIO_HttpBuildRequest_ex FAILED");

    // Hook wolfIO_HttpProcessResponse
    uintptr_t addrHttpResp = amlBase + OFF_HTTP_RESPONSE;
    if (patchThumb(addrHttpResp | 1, (void*)hooked_HttpResponse, (void**)&orig_HttpResponse))
        writeLog("[Init] wolfIO_HttpProcessResponse hooked OK");
    else
        writeLog("[Init] wolfIO_HttpProcessResponse FAILED");

    writeLog("[Init] TrafficSniffer siap!");
    writeLog("[Info] Output: /sdcard/trafficsniffer_dump.txt");

    pthread_t tid;
    pthread_create(&tid, NULL, flushThread, NULL);
    pthread_detach(tid);
}
