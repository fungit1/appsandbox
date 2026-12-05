/*
 * appsandbox-clipboard-reader.exe ??? Guest-side clipboard reader for AppSandbox.
 *
 * Runs as the interactive USER (spawned by agent via WTSQueryUserToken)
 * so it can fully enumerate and read the user's clipboard.
 *
 * Listens on AF_HYPERV socket (GUID :0006) for the host IDD display to
 * connect.  Handles the guest->host clipboard direction:
 *   - Monitors clipboard via AddClipboardFormatListener
 *   - On WM_CLIPBOARDUPDATE: enumerates formats, sends FORMAT_LIST to host
 *   - On FORMAT_DATA_REQ from host: reads clipboard data, sends
 *     FORMAT_DATA_RESP (including FILE_DATA for CF_HDROP)
 *
 * Host->guest clipboard is handled separately by appsandbox-clipboard.exe
 * (SYSTEM, GUID :0005).
 *
 * Logs to %TEMP%\clipboard-reader.log (user-writable).
 */

#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <shellapi.h>
#include <shlobj.h>
#include "../transport/asb_transport.h"   /* AF_HYPERV on PC, ivshmem on Mac */

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

/* ---- Hyper-V socket definitions ---- */

#define AF_HYPERV 34

typedef struct _SOCKADDR_HV {
    ADDRESS_FAMILY Family;
    USHORT Reserved;
    GUID VmId;
    GUID ServiceId;
} SOCKADDR_HV;

static const GUID HV_GUID_WILDCARD =
    { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

/* Clipboard reader channel: {A5B0CAFE-0006-4000-8000-000000000001} */
static const GUID CLIPBOARD_READER_SERVICE_GUID =
    { 0xa5b0cafe, 0x0006, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };

/* ---- Clipboard protocol (must match host-side vm_display_idd.c) ---- */

#define CLIP_MAGIC          0x504C4341  /* "ACLP" little-endian */
#define CLIP_READY_MAGIC    0x59444C43  /* "CLDY" little-endian */

#define CLIP_MSG_FORMAT_LIST      1
#define CLIP_MSG_FORMAT_DATA_REQ  2
#define CLIP_MSG_FORMAT_DATA_RESP 3
#define CLIP_MSG_FILE_DATA        4
#define CLIP_MSG_FILE_LIST        5   /* guest -> host: file metadata for lazy files */
#define CLIP_MSG_FILE_DATA_REQ    6   /* host -> guest: request one file's bytes */
#define CLIP_MSG_PULL_LIST        7   /* host -> guest: re-send the current list */
#define CLIP_MSG_HOST_CAPABILITY  8   /* host -> guest: host feature flags */
#define CLIP_MSG_PULL_HOST_LIST   9   /* guest -> host: re-send the current host list */

/* Sent by a new host immediately after READY.  Stock 0.1.14 guests drain this
   unknown message and continue.  A new guest stays on the old eager CF_HDROP
   path until it sees the lazy-files bit, which keeps old host + new guest
   compatible. */
#define CLIP_HOST_CAP_LAZY_FILES  0x00000001u

/* Appended after the FORMAT_LIST entries when the guest will follow up with
   CLIP_MSG_FILE_LIST and wants files rendered lazily (on paste).  Stock 0.1.14
   hosts reject trailing bytes, so this is only sent after the host announces
   CLIP_HOST_CAP_LAZY_FILES. */
#define CLIP_LAZY_MARKER          0x5A594C46u   /* "FLZY" */

#define CLIP_MAX_FORMATS    64
#define CLIP_MAX_PAYLOAD    (64 * 1024 * 1024)  /* 64 MB */
#define CLIP_FILE_LIST_MAX  (4 * 1024 * 1024)   /* metadata frames are small */
#define CLIP_PULL_WAIT_MS   10000               /* focus-bypass token lifetime */
/* The stock 10 s send timeout was fine for headers but fatal for a 20 GB body:
   one 1 MB chunk can block longer than that while the host writes a huge file,
   asb_send() returns a short count, and the guest silently stops sending while
   the socket stays open.  Give file bodies the same 10 minute hard limit the
   host uses, and fail the connection loudly if it is ever exceeded. */
#define CLIP_BODY_SEND_MS   (10 * 60 * 1000)
#define CLIP_FILE_CHUNK     (1024 * 1024)        /* 1 MB */
#define CLIP_META_MAX       4096
#define CLIP_ROOT_MAX       64
#define CLIP_WALK_MAX_DEPTH 64

#pragma pack(push, 1)
typedef struct {
    UINT32 magic;
    UINT32 msg_type;
    UINT32 format;
    UINT32 data_size;
} ClipHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    UINT32 path_len;     /* relative path length in bytes (UTF-16LE, no null) */
    UINT64 file_size;    /* file data bytes that follow (0 for directories) */
    UINT8  is_directory; /* 1 = directory entry, 0 = regular file */
} ClipFileInfo;
#pragma pack(pop)

/* ---- Globals ---- */

static AsbConn * volatile g_client_sock = NULL;
static CRITICAL_SECTION g_send_cs;
static HWND g_msg_hwnd = NULL;
static char g_log_path[MAX_PATH];

/* Focus-gated sync: the clipboard writer (SYSTEM, :0005) creates this
 * named event and sets/resets it when the host sends SYNC_ENABLE.
 * We check it before sending FORMAT_LIST to the host. */
static HANDLE g_sync_event = NULL;
#define CLIP_SYNC_EVENT_NAME L"Global\\AppSandboxClipSync"

static BOOL clip_sync_is_enabled(void)
{
    if (!g_sync_event) return TRUE;
    return WaitForSingleObject(g_sync_event, 0) == WAIT_OBJECT_0;
}

#define WM_CLIP_DATA_REQ (WM_USER + 201)
#define WM_CLIP_PUSH_LIST (WM_USER + 202)

/* Lazy file serving: the host asks for one file at a time by index into the
 * metadata most recently sent in CLIP_MSG_FILE_LIST.  g_serving defers a new
 * FORMAT_LIST while a file is streaming, so a list can never appear in the
 * middle of a file body on the wire. */
typedef struct {
    wchar_t rel[MAX_PATH];
    wchar_t full[MAX_PATH];
    UINT64  size;
    DWORD   attrs;
    int     is_dir;
} GFileMeta;

static GFileMeta * volatile g_reader_meta = NULL;
static volatile LONG g_reader_meta_count = 0;
static volatile LONG g_serving = 0;
static volatile LONG g_update_pending = 0;

/* A PULL_LIST grants one bounded focus-bypass for the resulting list.  The
   host keeps an identical 10 s token; an old guest that ignores PULL_LIST
   must never keep the gate open indefinitely. */
static volatile LONG g_pull_token = 0;
static ULONGLONG     g_pull_deadline = 0;

/* Set only after the host sends CLIP_MSG_HOST_CAPABILITY with the lazy-files
   bit.  Cleared on every reconnect so a capable host cannot leak into a later
   connection to an old host. */
static volatile LONG g_host_lazy_capable = 0;

/* ---- Logging ---- */

static void reader_log(const char *fmt, ...)
{
    FILE *f;
    va_list ap;
    SYSTEMTIME st;

    if (fopen_s(&f, g_log_path, "a") != 0 || !f)
        return;
    GetLocalTime(&st);
    fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d] ",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

/* ---- Reliable send/recv (socket) ---- */

static BOOL send_all(AsbConn *s, const void *buf, int len)
{
    return asb_send(s, buf, len) == len;
}

static BOOL recv_exact(AsbConn *s, void *buf, int len)
{
    int got = 0;
    while (got < len) {
        int n = asb_recv(s, (char *)buf + got, len - got);
        if (n <= 0) return FALSE;
        got += n;
    }
    return TRUE;
}

/* Send on the connection (caller must hold g_send_cs) */
static BOOL send_all_locked(const void *buf, int len)
{
    AsbConn *s = g_client_sock;
    if (!s) return FALSE;
    return asb_send(s, buf, len) == len;
}

/* A failed body send must tear the connection down.  Otherwise the guest
   simply stops producing while the host still sees link=1 and waits for bytes
   that will never arrive.  shutdown() makes the host's next recv fail, so the
   paste errors out instead of hanging until its watchdog expires. */
static void clip_break_connection(void)
{
    AsbConn *s = g_client_sock;
    if (s && !asb_transport_is_ivshmem()) {
        SOCKET sk = (SOCKET)asb_conn_socket_u64(s);
        if (sk != INVALID_SOCKET) shutdown(sk, SD_BOTH);
    }
}

/* ---- Skip non-transferable formats ---- */

/* OLE "shell file" formats.  The guest clipboard writer advertises files with
 * FileGroupDescriptorW + FileContents (lazy, streamed on paste); those cannot
 * be read with GetClipboardData() and must never be echoed back to the host.
 * The normal guest->host file path is CF_HDROP. */
static UINT g_cf_file_desc_w = 0;
static UINT g_cf_file_desc_a = 0;
static UINT g_cf_file_contents = 0;
static UINT g_cf_file_name_w = 0;
static UINT g_cf_file_name_a = 0;

static BOOL should_skip_format(UINT fmt)
{
    if (fmt != 0 &&
        (fmt == g_cf_file_desc_w || fmt == g_cf_file_desc_a ||
         fmt == g_cf_file_contents ||
         fmt == g_cf_file_name_w || fmt == g_cf_file_name_a))
        return TRUE;

    switch (fmt) {
    case 0:
    case CF_BITMAP:
    case CF_PALETTE:
    case CF_OWNERDISPLAY:
    case CF_METAFILEPICT:
    case CF_ENHMETAFILE:
    case CF_DSPTEXT:
    case CF_DSPBITMAP:
    case CF_DSPMETAFILEPICT:
    case CF_DSPENHMETAFILE:
        return TRUE;
    default:
        return FALSE;
    }
}

/* ---- Send file entry over socket ---- */

static BOOL clip_send_file_entry(const wchar_t *full_path, const wchar_t *rel_path)
{
    ClipHeader hdr;
    ClipFileInfo fi;
    DWORD attrs = GetFileAttributesW(full_path);
    UINT32 path_bytes;

    if (attrs == INVALID_FILE_ATTRIBUTES) return TRUE;
    if (!rel_path || !*rel_path) return TRUE;
    path_bytes = (UINT32)(wcslen(rel_path) * sizeof(wchar_t));
    if (path_bytes == 0 ||
        path_bytes > (UINT32)((MAX_PATH - 1) * sizeof(wchar_t)) ||
        (path_bytes % sizeof(wchar_t)) != 0)
        return FALSE;
    fi.path_len = path_bytes;

    if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
        WIN32_FIND_DATAW fd;
        wchar_t search[MAX_PATH];
        HANDLE h;

        fi.file_size = 0;
        fi.is_directory = 1;
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = 0;
        hdr.data_size = (UINT32)sizeof(fi) + path_bytes;

        if (!send_all_locked(&hdr, sizeof(hdr))) return FALSE;
        if (!send_all_locked(&fi, sizeof(fi))) return FALSE;
        if (path_bytes > 0 && !send_all_locked(rel_path, (int)path_bytes)) return FALSE;

        swprintf_s(search, MAX_PATH, L"%s\\*", full_path);
        h = FindFirstFileW(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child_full[MAX_PATH], child_rel[MAX_PATH];
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                swprintf_s(child_full, MAX_PATH, L"%s\\%s", full_path, fd.cFileName);
                swprintf_s(child_rel, MAX_PATH, L"%s\\%s", rel_path, fd.cFileName);
                if (!clip_send_file_entry(child_full, child_rel)) {
                    FindClose(h);
                    return FALSE;
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    } else {
        HANDLE hFile = CreateFileW(full_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        LARGE_INTEGER size;
        BYTE *chunk;
        UINT64 remaining;

        if (hFile == INVALID_HANDLE_VALUE) return TRUE;
        chunk = (BYTE *)HeapAlloc(GetProcessHeap(), 0, CLIP_FILE_CHUNK);
        if (!chunk) { CloseHandle(hFile); return FALSE; }
        GetFileSizeEx(hFile, &size);
        fi.file_size = (UINT64)size.QuadPart;
        fi.is_directory = 0;
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = 0;
        hdr.data_size = (UINT32)sizeof(fi) + path_bytes;

        if (!send_all_locked(&hdr, sizeof(hdr)) ||
            !send_all_locked(&fi, sizeof(fi)) ||
            (path_bytes > 0 && !send_all_locked(rel_path, (int)path_bytes))) {
            HeapFree(GetProcessHeap(), 0, chunk);
            CloseHandle(hFile);
            return FALSE;
        }
        remaining = fi.file_size;
        while (remaining > 0) {
            DWORD to_read = remaining > CLIP_FILE_CHUNK ? CLIP_FILE_CHUNK : (DWORD)remaining;
            DWORD bytes_read;
            if (!ReadFile(hFile, chunk, to_read, &bytes_read, NULL) || bytes_read == 0) {
                HeapFree(GetProcessHeap(), 0, chunk);
                CloseHandle(hFile);
                return FALSE;
            }
            if (!send_all_locked(chunk, (int)bytes_read)) {
                HeapFree(GetProcessHeap(), 0, chunk);
                CloseHandle(hFile);
                return FALSE;
            }
            remaining -= bytes_read;
        }
        HeapFree(GetProcessHeap(), 0, chunk);
        CloseHandle(hFile);
    }
    return TRUE;
}

/* ---- Lazy file metadata (guest -> host) ---- */

static void clip_meta_walk(GFileMeta *arr, int *count, int cap,
                           const wchar_t *full, const wchar_t *rel, int depth)
{
    GFileMeta *e;
    DWORD attrs;

    if (*count >= cap || depth > CLIP_WALK_MAX_DEPTH) return;

    attrs = GetFileAttributesW(full);
    if (attrs == INVALID_FILE_ATTRIBUTES) return;

    e = &arr[*count];
    wcscpy_s(e->rel, MAX_PATH, rel);
    wcscpy_s(e->full, MAX_PATH, full);
    e->attrs  = attrs;
    e->is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
    e->size   = 0;
    if (!e->is_dir) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(full, GetFileExInfoStandard, &fad))
            e->size = ((UINT64)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    }
    (*count)++;

    if (e->is_dir) {
        WIN32_FIND_DATAW fd;
        wchar_t pattern[MAX_PATH];
        HANDLE h;

        _snwprintf_s(pattern, MAX_PATH, _TRUNCATE, L"%s\\*", full);
        h = FindFirstFileW(pattern, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child_full[MAX_PATH], child_rel[MAX_PATH];
                if (wcscmp(fd.cFileName, L".") == 0 ||
                    wcscmp(fd.cFileName, L"..") == 0) continue;
                _snwprintf_s(child_full, MAX_PATH, _TRUNCATE,
                             L"%s\\%s", full, fd.cFileName);
                _snwprintf_s(child_rel, MAX_PATH, _TRUNCATE,
                             L"%s\\%s", rel, fd.cFileName);
                clip_meta_walk(arr, count, cap, child_full, child_rel, depth + 1);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
}

/* Number of leading metadata entries that fit in one bounded FILE_LIST. */
static int clip_file_list_sendable_count(GFileMeta *meta, int count)
{
    int i, n = 0;
    SIZE_T total = 4;

    for (i = 0; i < count; i++) {
        SIZE_T name_len = wcslen(meta[i].rel) * sizeof(wchar_t);
        SIZE_T entry = 4 + name_len + 8 + 4 + 1;
        if (name_len == 0 || (name_len % sizeof(wchar_t)) != 0 ||
            total + entry > CLIP_FILE_LIST_MAX)
            break;
        total += entry;
        n++;
    }
    return n;
}

/* Send the metadata for the snapshot just published as g_reader_meta.
   Caller holds g_send_cs. */
static void clip_send_file_list_locked(void)
{
    ClipHeader hdr;
    BYTE *buf;
    int i, off, count;
    SIZE_T total = 4;

    /* The host requires every entry to be present, so truncate the snapshot
       (not the frame) if it would grow past CLIP_FILE_LIST_MAX. */
    count = clip_file_list_sendable_count(g_reader_meta, (int)g_reader_meta_count);
    if (count == 0) {
        g_reader_meta_count = 0;
        reader_log("FILE_LIST skipped: no representable entries.");
        return;
    }

    /* Serving must never expose an index the host did not receive. */
    g_reader_meta_count = count;
    for (i = 0; i < count; i++)
        total += 4 + wcslen(g_reader_meta[i].rel) * sizeof(wchar_t) + 8 + 4 + 1;

    buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, total);
    if (!buf) {
        reader_log("clip_send_file_list: out of memory (%lu bytes).",
                   (unsigned long)total);
        return;
    }

    *(UINT32 *)buf = (UINT32)count;
    off = 4;
    for (i = 0; i < count; i++) {
        UINT32 name_len = (UINT32)(wcslen(g_reader_meta[i].rel) * sizeof(wchar_t));
        *(UINT32 *)(buf + off) = name_len; off += 4;
        memcpy(buf + off, g_reader_meta[i].rel, name_len); off += name_len;
        memcpy(buf + off, &g_reader_meta[i].size, 8); off += 8;
        *(UINT32 *)(buf + off) = g_reader_meta[i].attrs; off += 4;
        buf[off++] = g_reader_meta[i].is_dir ? 1 : 0;
    }

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FILE_LIST;
    hdr.format = 0;
    hdr.data_size = (UINT32)off;

    send_all_locked(&hdr, sizeof(hdr));
    send_all_locked(buf, off);
    HeapFree(GetProcessHeap(), 0, buf);

    reader_log("FILE_LIST sent: %d entries.", count);
    for (i = 0; i < count && i < 8; i++)
        reader_log("  [%d] '%ls' %llu bytes%s", i, g_reader_meta[i].rel,
                   (unsigned long long)g_reader_meta[i].size,
                   g_reader_meta[i].is_dir ? " (dir)" : "");
    if (count > 8)
        reader_log("  ... and %d more.", count - 8);
}

/* Serve one file's bytes for a host paste (CLIP_MSG_FILE_DATA_REQ).  Runs on
   the recv thread: no clipboard access, only disk I/O on the snapshot. */
static void clip_serve_file_request(UINT32 idx)
{
    ClipHeader hdr;
    ClipFileInfo fi;
    GFileMeta *e = NULL;
    HANDLE hFile = INVALID_HANDLE_VALUE;

    InterlockedIncrement(&g_serving);
    EnterCriticalSection(&g_send_cs);

    if (idx < (UINT32)g_reader_meta_count)
        e = &g_reader_meta[idx];

    ZeroMemory(&fi, sizeof(fi));
    if (e) {
        fi.path_len = (UINT32)(wcslen(e->rel) * sizeof(wchar_t));
        if (!e->is_dir) {
            LARGE_INTEGER size;
            /* Share everything: the guest app may still hold the source file
               open.  If it still cannot be opened, clear path_len so the host
               aborts the paste instead of saving an empty file. */
            hFile = CreateFileW(e->full, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hFile == INVALID_HANDLE_VALUE) {
                reader_log("Cannot open '%ls' for paste (error %lu); failing request.",
                           e->full, GetLastError());
                fi.path_len = 0;
            } else if (GetFileSizeEx(hFile, &size)) {
                fi.file_size = (UINT64)size.QuadPart;
            } else {
                CloseHandle(hFile);
                hFile = INVALID_HANDLE_VALUE;
                fi.path_len = 0;
            }
        }
    } else {
        reader_log("File data request for unknown index %u.", idx);
    }

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FILE_DATA;
    /* Tag the reply with the requested index (1-based) so the host can tell it
       apart from an eager CF_HDROP file stream that may be interleaved on the
       wire; 0 means "eager stream". */
    hdr.format = idx + 1;
    hdr.data_size = (UINT32)sizeof(fi) + fi.path_len;

    if (e)
        reader_log("Serving idx=%u '%ls' (%llu bytes, dir=%d, open=%d).",
                   idx, e->rel, (unsigned long long)fi.file_size,
                   e->is_dir ? 1 : 0,
                   hFile != INVALID_HANDLE_VALUE ? 1 : 0);

    if (send_all_locked(&hdr, sizeof(hdr)) &&
        send_all_locked(&fi, sizeof(fi)) &&
        (fi.path_len == 0 || send_all_locked(e->rel, (int)fi.path_len))) {
        if (hFile != INVALID_HANDLE_VALUE) {
            AsbConn *body_sock = g_client_sock;
            BYTE *chunk = (BYTE *)HeapAlloc(GetProcessHeap(), 0, CLIP_FILE_CHUNK);
            UINT64 remaining = fi.file_size;
            UINT64 total = fi.file_size;
            BOOL served = TRUE;

            /* Headers use the stock 10 s timeout; a multi-GB body needs much
               more or a single slow chunk silently ends the transfer. */
            if (body_sock) asb_set_timeout(body_sock, 5000, CLIP_BODY_SEND_MS);

            while (chunk && remaining > 0) {
                DWORD to_read = remaining > CLIP_FILE_CHUNK ? CLIP_FILE_CHUNK : (DWORD)remaining;
                DWORD bytes_read = 0;
                if (!ReadFile(hFile, chunk, to_read, &bytes_read, NULL) || bytes_read == 0) {
                    reader_log("Read of '%ls' failed at %llu/%llu bytes (error %lu).",
                               e->full,
                               (unsigned long long)(total - remaining),
                               (unsigned long long)total, GetLastError());
                    served = FALSE;
                    break;
                }
                if (!send_all_locked(chunk, (int)bytes_read)) {
                    DWORD err = WSAGetLastError();
                    reader_log("Send of file %u failed at %llu/%llu bytes "
                               "(send error %lu); closing the connection.",
                               idx,
                               (unsigned long long)(total - remaining),
                               (unsigned long long)total, err);
                    served = FALSE;
                    clip_break_connection();
                    break;
                }
                remaining -= bytes_read;
            }
            if (!served) clip_break_connection();  /* e.g. the source vanished */
            if (body_sock) asb_set_timeout(body_sock, 5000, 10000);
            if (chunk) HeapFree(GetProcessHeap(), 0, chunk);
            if (served)
                reader_log("Served file %u (%llu bytes).", idx,
                           (unsigned long long)fi.file_size);
        }
    } else {
        reader_log("Could not send the reply header for file %u (host gone).", idx);
    }

    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);

    LeaveCriticalSection(&g_send_cs);
    InterlockedDecrement(&g_serving);

    if (InterlockedExchange(&g_update_pending, 0) && g_msg_hwnd)
        PostMessageW(g_msg_hwnd, WM_CLIP_PUSH_LIST, 0, 0);
}

/* ---- Send format list to host (clipboard changed locally) ---- */

static void clip_send_format_list(BOOL allow_focus_bypass)
{
    ClipHeader hdr;
    UINT fmt;
    BYTE buf[16384];
    int offset = 4;
    UINT32 count = 0;
    BOOL has_hdrop = FALSE;
    wchar_t roots[CLIP_ROOT_MAX][MAX_PATH];
    int root_count = 0;
    GFileMeta *meta = NULL;
    int meta_count = 0;
    BOOL lazy = FALSE;
    BOOL lazy_sent = FALSE;
    BOOL pull_bypass = FALSE;
    BOOL host_lazy = InterlockedCompareExchange(&g_host_lazy_capable, 0, 0) != 0;

    if (g_client_sock == NULL) return;
    if (allow_focus_bypass &&
        InterlockedCompareExchange(&g_pull_token, 0, 0) != 0 &&
        GetTickCount64() < g_pull_deadline)
        pull_bypass = TRUE;
    if (!pull_bypass && !clip_sync_is_enabled()) {
        reader_log("Format list suppressed (clipboard sync is off).");
        return;
    }

    if (!OpenClipboard(g_msg_hwnd)) {
        reader_log("clip_send_format_list: OpenClipboard failed (%lu).", GetLastError());
        return;
    }

    {
        has_hdrop = IsClipboardFormatAvailable(CF_HDROP);

        fmt = 0;
        while ((fmt = EnumClipboardFormats(fmt)) != 0 && count < CLIP_MAX_FORMATS) {
            char name[256];
            int name_len = 0;

            if (fmt == 0 || fmt > 0xFFFF) continue;
            if (should_skip_format(fmt)) continue;
            if (has_hdrop && fmt != CF_HDROP) continue;

            if (fmt >= 0xC000)
                name_len = GetClipboardFormatNameA(fmt, name, sizeof(name));
            if (name_len < 0 || name_len >= 256) name_len = 0;

            if (offset + 8 + name_len > (int)sizeof(buf)) break;

            *(UINT32 *)(buf + offset) = fmt;       offset += 4;
            *(UINT32 *)(buf + offset) = (UINT32)name_len; offset += 4;
            if (name_len > 0) {
                memcpy(buf + offset, name, name_len);
                offset += name_len;
            }
            count++;
        }

        /* Snapshot the dropped paths while the clipboard is open; walking the
           tree happens after CloseClipboard so other apps are not blocked. */
        if (has_hdrop) {
            HANDLE hData = GetClipboardData(CF_HDROP);
            if (hData) {
                UINT n = DragQueryFileW((HDROP)hData, 0xFFFFFFFF, NULL, 0);
                UINT i;
                if (n > CLIP_ROOT_MAX) n = CLIP_ROOT_MAX;
                for (i = 0; i < n; i++) {
                    if (DragQueryFileW((HDROP)hData, i, roots[root_count], MAX_PATH) > 0)
                        root_count++;
                }
            }
        }
    }
    CloseClipboard();

    if (count == 0) {
        /* An empty list is still sent: the host pairs every push with one
           echoed FORMAT_LIST to suppress it, and a discarded echo would make
           the next genuine guest copy disappear.  A zero-format list is a
           no-op for old and new hosts. */
        reader_log("No transferable formats; sending empty list.");
    }

    /* Build the metadata snapshot for lazy FileContents only if this host
       announced support.  Old hosts get the original eager CF_HDROP stream. */
    if (host_lazy && root_count > 0) {
        int i;
        meta = (GFileMeta *)HeapAlloc(GetProcessHeap(), 0,
                                      sizeof(GFileMeta) * (size_t)CLIP_META_MAX);
        if (meta) {
            for (i = 0; i < root_count && meta_count < CLIP_META_MAX; i++) {
                const wchar_t *name = wcsrchr(roots[i], L'\\');
                name = name ? name + 1 : roots[i];
                clip_meta_walk(meta, &meta_count, CLIP_META_MAX, roots[i], name, 0);
            }
            lazy = (meta_count > 0 &&
                    clip_file_list_sendable_count(meta, meta_count) > 0);
            if (!lazy) {
                HeapFree(GetProcessHeap(), 0, meta);
                meta = NULL;
            }
        }
    } else if (root_count > 0 && !host_lazy) {
        reader_log("Lazy files not enabled by host; using eager CF_HDROP.");
    }

    *(UINT32 *)buf = count;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FORMAT_LIST;
    hdr.format = 0;

    /* Check before taking g_send_cs: the recv thread holds it for the whole
       file body, and blocking the window thread there would freeze the guest
       clipboard for the duration of a paste.  The serve posts
       WM_CLIP_PUSH_LIST when it finishes, so a deferred list is retried. */
    if (InterlockedCompareExchange(&g_serving, 0, 0) > 0) {
        InterlockedExchange(&g_update_pending, 1);
        if (meta) HeapFree(GetProcessHeap(), 0, meta);
        if (InterlockedCompareExchange(&g_serving, 0, 0) == 0 && g_msg_hwnd)
            PostMessageW(g_msg_hwnd, WM_CLIP_PUSH_LIST, 0, 0);
        reader_log("Format list deferred (file transfer in progress).");
        return;
    }

    EnterCriticalSection(&g_send_cs);

    /* Re-check under the lock: a serve may have started meanwhile. */
    if (InterlockedCompareExchange(&g_serving, 0, 0) > 0) {
        InterlockedExchange(&g_update_pending, 1);
        LeaveCriticalSection(&g_send_cs);
        if (meta) HeapFree(GetProcessHeap(), 0, meta);
        if (InterlockedCompareExchange(&g_serving, 0, 0) == 0 && g_msg_hwnd)
            PostMessageW(g_msg_hwnd, WM_CLIP_PUSH_LIST, 0, 0);
        reader_log("Format list deferred (file transfer in progress).");
        return;
    }

    /* Consume the PULL_LIST token only when the list is really going out.  If
       a file serve deferred this list, the token stays valid for the retry
       until its ten-second deadline. */
    if (pull_bypass) {
        if (InterlockedCompareExchange(&g_pull_token, 0, 0) != 0 &&
            GetTickCount64() < g_pull_deadline) {
            InterlockedExchange(&g_pull_token, 0);
            g_pull_deadline = 0;
        } else {
            pull_bypass = FALSE;
            if (!clip_sync_is_enabled()) {
                LeaveCriticalSection(&g_send_cs);
                if (meta) HeapFree(GetProcessHeap(), 0, meta);
                reader_log("PULL_LIST expired before the list was sent.");
                return;
            }
        }
    }

    if (lazy && offset + 4 <= (int)sizeof(buf)) {
        *(UINT32 *)(buf + offset) = CLIP_LAZY_MARKER;
        offset += 4;
        lazy_sent = TRUE;

        /* Publish the snapshot (safe: an in-flight serve holds g_send_cs). */
        if (g_reader_meta) HeapFree(GetProcessHeap(), 0, (void *)g_reader_meta);
        g_reader_meta = meta;
        g_reader_meta_count = meta_count;
        meta = NULL;
    }

    hdr.data_size = (UINT32)offset;
    send_all_locked(&hdr, sizeof(hdr));
    send_all_locked(buf, offset);

    if (lazy_sent && g_reader_meta_count > 0)
        clip_send_file_list_locked();

    LeaveCriticalSection(&g_send_cs);

    if (meta) HeapFree(GetProcessHeap(), 0, meta);

    reader_log("Sent format list (%u formats)%s.", count,
               lazy ? " [lazy files]" : "");
}

/* ---- Handle FORMAT_DATA_REQ from host ---- */

static void clip_handle_data_request(UINT fmt)
{
    ClipHeader hdr;

    if (fmt == CF_HDROP) {
        wchar_t (*paths)[MAX_PATH] = NULL;
        int path_count = 0;
        int snap_failed = 0;

        /* Snapshot the dropped paths while the clipboard is open, then release
           it again. Holding OpenClipboard() across a multi-gigabyte transfer
           would lock every other application on the guest out of the clipboard
           for the whole transfer (the host side already does this). */
        if (OpenClipboard(g_msg_hwnd)) {
            HANDLE hData = GetClipboardData(CF_HDROP);
            if (hData) {
                HDROP hDrop = (HDROP)hData;
                UINT file_count = DragQueryFileW(hDrop, 0xFFFFFFFF, NULL, 0);
                UINT fi;
                if (file_count > CLIP_MAX_FORMATS) file_count = CLIP_MAX_FORMATS;
                paths = (wchar_t (*)[MAX_PATH])HeapAlloc(
                    GetProcessHeap(), 0, sizeof(wchar_t[MAX_PATH]) * file_count);
                if (paths) {
                    for (fi = 0; fi < file_count; fi++)
                        DragQueryFileW(hDrop, fi, paths[path_count++], MAX_PATH);
                } else {
                    snap_failed = 1;
                }
                reader_log("Data request CF_HDROP - %u file(s).", file_count);
            } else {
                reader_log("GetClipboardData(CF_HDROP) returned NULL.");
            }
            CloseClipboard();
        } else {
            reader_log("OpenClipboard failed for CF_HDROP (%lu).", GetLastError());
        }

        if (path_count == 0 || snap_failed) {
            if (paths) HeapFree(GetProcessHeap(), 0, paths);
            hdr.magic = CLIP_MAGIC;
            hdr.msg_type = CLIP_MSG_FORMAT_DATA_RESP;
            hdr.format = CF_HDROP;
            hdr.data_size = 0;
            EnterCriticalSection(&g_send_cs);
            send_all_locked(&hdr, sizeof(hdr));
            LeaveCriticalSection(&g_send_cs);
            return;
        }

        /* Block new format lists from interleaving (counter, so a lazy serve
           on the recv thread is not clobbered). */
        InterlockedIncrement(&g_serving);
        EnterCriticalSection(&g_send_cs);
        {
            int i;
            for (i = 0; i < path_count; i++) {
                wchar_t *name = wcsrchr(paths[i], L'\\');
                name = name ? name + 1 : paths[i];
                clip_send_file_entry(paths[i], name);
            }
            hdr.magic = CLIP_MAGIC;
            hdr.msg_type = CLIP_MSG_FORMAT_DATA_RESP;
            hdr.format = CF_HDROP;
            hdr.data_size = 0;
            send_all_locked(&hdr, sizeof(hdr));
        }
        LeaveCriticalSection(&g_send_cs);
        InterlockedDecrement(&g_serving);

        if (paths) HeapFree(GetProcessHeap(), 0, paths);

        /* Drain a format list that was deferred while we streamed. */
        if (InterlockedExchange(&g_update_pending, 0) && g_msg_hwnd)
            PostMessageW(g_msg_hwnd, WM_CLIP_PUSH_LIST, 0, 0);
        return;
    }
    /* Regular format */
    if (OpenClipboard(g_msg_hwnd)) {
        HANDLE hData = GetClipboardData(fmt);
        void *ptr = hData ? GlobalLock(hData) : NULL;
        SIZE_T size = ptr ? GlobalSize(hData) : 0;

        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FORMAT_DATA_RESP;
        hdr.format = fmt;
        hdr.data_size = (ptr && size <= CLIP_MAX_PAYLOAD) ? (UINT32)size : 0;

        EnterCriticalSection(&g_send_cs);
        send_all_locked(&hdr, sizeof(hdr));
        if (hdr.data_size > 0)
            send_all_locked(ptr, (int)hdr.data_size);
        LeaveCriticalSection(&g_send_cs);

        if (ptr) GlobalUnlock(hData);
        CloseClipboard();
        reader_log("Responded format %u (%u bytes).", fmt, hdr.data_size);
    } else {
        reader_log("OpenClipboard failed for format %u (%lu).", fmt, GetLastError());
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FORMAT_DATA_RESP;
        hdr.format = fmt;
        hdr.data_size = 0;
        EnterCriticalSection(&g_send_cs);
        send_all_locked(&hdr, sizeof(hdr));
        LeaveCriticalSection(&g_send_cs);
    }
}

/* ---- Recv thread: handles FORMAT_DATA_REQ from host ---- */

static DWORD WINAPI recv_thread_proc(LPVOID param)
{
    AsbConn *s = (AsbConn *)param;
    ClipHeader hdr;

    reader_log("Recv thread started.");

    while (1) {
        int ready;

        /* handle_client() installs the stock 5 s receive timeout.  Poll first:
           calling recv() on an idle link would time out and tear down a healthy
           connection every 5 seconds.  The original 0.1.14 reader did the same
           poll-before-recv; dropping it caused endless reconnect churn and
           invalidated every in-flight lazy transfer. */
        ready = asb_poll(s, 100);
        if (ready < 0) break;
        if (!ready) continue;

        if (!recv_exact(s, &hdr, sizeof(hdr)))
            break;

        if (hdr.magic != CLIP_MAGIC) {
            reader_log("Bad magic 0x%08X, disconnecting.", hdr.magic);
            break;
        }

        switch (hdr.msg_type) {
        case CLIP_MSG_FORMAT_DATA_REQ:
            if (hdr.data_size != 0) {
                reader_log("FORMAT_DATA_REQ has %u unexpected bytes.",
                           hdr.data_size);
                goto done;
            }
            reader_log("Data request for format %u.", hdr.format);
            /* Post to msg window thread so clipboard is accessed there */
            PostMessageW(g_msg_hwnd, WM_CLIP_DATA_REQ, (WPARAM)hdr.format, 0);
            break;

        case CLIP_MSG_FILE_DATA_REQ: {
            UINT32 idx = 0;

            if (hdr.data_size != 4) {
                reader_log("FILE_DATA_REQ has bad size %u.", hdr.data_size);
                goto done;
            }
            if (!recv_exact(s, &idx, 4)) goto done;
            clip_serve_file_request(idx);
            break;
        }

        case CLIP_MSG_HOST_CAPABILITY: {
            UINT32 caps = 0;

            if (hdr.data_size != 4) {
                reader_log("HOST_CAPABILITY has bad size %u.", hdr.data_size);
                goto done;
            }
            if (!recv_exact(s, &caps, 4)) goto done;

            if (caps & CLIP_HOST_CAP_LAZY_FILES) {
                InterlockedExchange(&g_host_lazy_capable, 1);
                reader_log("Host advertised lazy-file support.");
            } else {
                InterlockedExchange(&g_host_lazy_capable, 0);
                reader_log("Host did not advertise lazy-file support; using eager files.");
            }
            break;
        }

        case CLIP_MSG_PULL_LIST: {
            /* The host's advertised list is stale (a paste was refused).
               Re-send the current clipboard list; if a file body is being
               served, clip_send_format_list defers and posts again when the
               serve finishes.  The focus-bypass token expires with the host's
               identical 10 s window. */
            if (hdr.data_size != 0) {
                reader_log("PULL_LIST has %u unexpected bytes.", hdr.data_size);
                goto done;
            }
            InterlockedExchange(&g_pull_token, 1);
            g_pull_deadline = GetTickCount64() + CLIP_PULL_WAIT_MS;
            reader_log("Host asked for the current clipboard list.");
            if (g_msg_hwnd) PostMessageW(g_msg_hwnd, WM_CLIP_PUSH_LIST, 0, 0);
            break;
        }
        default:
            reader_log("Unknown msg_type %u.", hdr.msg_type);
            if (hdr.data_size > 0) {
                BYTE skip[4096];
                UINT32 remaining = hdr.data_size;
                while (remaining > 0) {
                    int chunk = remaining > 4096 ? 4096 : (int)remaining;
                    if (!recv_exact(s, skip, chunk)) goto done;
                    remaining -= chunk;
                }
            }
            break;
        }
    }

done:
    reader_log("Recv thread exiting.");
    return 0;
}

/* ---- Message window for clipboard monitoring ---- */

static LRESULT CALLBACK clip_msg_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CLIPBOARDUPDATE:
        if (!clip_sync_is_enabled()) {
            reader_log("WM_CLIPBOARDUPDATE ignored (sync disabled).");
            break;
        }
        reader_log("WM_CLIPBOARDUPDATE ??? sending format list to host.");
        clip_send_format_list(FALSE);
        return 0;

    case WM_CLIP_DATA_REQ:
        clip_handle_data_request((UINT)wp);
        return 0;

    case WM_CLIP_PUSH_LIST:
        /* Only a fresh PULL_LIST may bypass the focus/sharing gate.  The send
           helper consumes the token only after it stops deferring, so a serve
           in progress does not lose the one-shot permission. */
        clip_send_format_list(TRUE);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI msg_window_thread(LPVOID param)
{
    WNDCLASSEXW wc;
    MSG msg;
    (void)param;

    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = clip_msg_wnd_proc;
    wc.hInstance      = GetModuleHandleW(NULL);
    wc.lpszClassName  = L"AppSandboxClipReader";
    RegisterClassExW(&wc);

    g_msg_hwnd = CreateWindowExW(0, L"AppSandboxClipReader", NULL,
                                  0, 0, 0, 0, 0, HWND_MESSAGE,
                                  NULL, GetModuleHandleW(NULL), NULL);
    if (!g_msg_hwnd) {
        reader_log("Failed to create message window (%lu).", GetLastError());
        return 1;
    }

    AddClipboardFormatListener(g_msg_hwnd);
    reader_log("Message window created, clipboard listener active.");

    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    RemoveClipboardFormatListener(g_msg_hwnd);
    DestroyWindow(g_msg_hwnd);
    g_msg_hwnd = NULL;
    return 0;
}

/* ---- Handle one host connection ---- */

static void handle_client(AsbConn *s)
{
    UINT32 ready = CLIP_READY_MAGIC;
    HANDLE recv_th;

    /* Send ready signal */
    if (asb_send(s, &ready, sizeof(ready)) != (int)sizeof(ready)) {
        reader_log("Failed to send ready signal.");
        return;
    }
    reader_log("Sent ready signal to host.");

    /* Idle peers must not hold the guest reader forever; the 0.1.14 reader
       used the same bounded receive/send timeouts. */
    asb_set_timeout(s, 5000, 10000);

    g_client_sock = s;
    InterlockedExchange(&g_pull_token, 0);
    g_pull_deadline = 0;
    InterlockedExchange(&g_host_lazy_capable, 0);

    /* Start recv thread */
    recv_th = CreateThread(NULL, 0, recv_thread_proc, (LPVOID)s, 0, NULL);
    if (!recv_th) {
        reader_log("Failed to create recv thread (%lu).", GetLastError());
        g_client_sock = NULL;
        return;
    }

    /* Wait for recv thread to finish (host disconnected) */
    WaitForSingleObject(recv_th, INFINITE);
    CloseHandle(recv_th);

    g_client_sock = NULL;
    InterlockedExchange(&g_pull_token, 0);
    g_pull_deadline = 0;
    InterlockedExchange(&g_host_lazy_capable, 0);
    reader_log("Host disconnected.");
}

/* ---- Main ---- */

int main(void)
{
    HANDLE msg_th;
    AsbListener *l;
    char tmp[MAX_PATH];

    /* Set up log path in user temp dir */
    GetTempPathA(MAX_PATH, tmp);
    sprintf_s(g_log_path, MAX_PATH, "%sclipboard-reader.log", tmp);

    reader_log("Starting (PID=%lu, session=%lu).",
               GetCurrentProcessId(),
               WTSGetActiveConsoleSessionId());

    InitializeCriticalSection(&g_send_cs);

    g_cf_file_desc_w   = RegisterClipboardFormatW(L"FileGroupDescriptorW");
    g_cf_file_desc_a   = RegisterClipboardFormatW(L"FileGroupDescriptor");
    g_cf_file_contents = RegisterClipboardFormatW(L"FileContents");
    g_cf_file_name_w   = RegisterClipboardFormatW(L"FileNameW");
    g_cf_file_name_a   = RegisterClipboardFormatW(L"FileName");

    g_sync_event = OpenEventW(SYNCHRONIZE, FALSE, CLIP_SYNC_EVENT_NAME);
    if (!g_sync_event)
        reader_log("Warning: could not open sync event (writer not running yet?).");

    /* Start message window thread (clipboard listener) */
    msg_th = CreateThread(NULL, 0, msg_window_thread, NULL, 0, NULL);
    if (!msg_th) {
        reader_log("Failed to create message window thread (%lu).", GetLastError());
        DeleteCriticalSection(&g_send_cs);
        return 1;
    }

    /* Wait a moment for message window to be created */
    Sleep(100);

    if (asb_transport_init() != 0) {
        reader_log("asb_transport_init failed.");
        DeleteCriticalSection(&g_send_cs);
        return 1;
    }

    l = asb_listen(ASB_CH_CLIPBOARD_READER);
    if (!l) {
        reader_log("asb_listen(ASB_CH_CLIPBOARD_READER) failed.");
        DeleteCriticalSection(&g_send_cs);
        return 1;
    }
    reader_log("Listening on clipboard-reader channel (transport=%s).",
               asb_transport_is_ivshmem() ? "ivshmem" : "hyperv");

    /* Accept loop ??? one client at a time */
    for (;;) {
        AsbConn *c = asb_accept(l, -1);
        if (!c) {
            Sleep(100);
            continue;
        }
        reader_log("Host connected.");
        handle_client(c);
        asb_close(c);
    }
}
