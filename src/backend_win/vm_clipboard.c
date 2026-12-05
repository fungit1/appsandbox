/*
 * vm_clipboard.c -- Per-VM clipboard synchronization over Hyper-V sockets.
 *
 * Extracted from vm_display_idd.c. Manages two channels:
 *   :0005  Host->guest (writer) ??? sends FORMAT_LIST, serves DATA_REQ
 *   :0006  Guest->host (reader) ??? receives FORMAT_LIST, fetches data
 *
 * Focus-gated: sync is disabled by default. The display window toggles
 * it on focus/blur. When disabled, no clipboard traffic flows in either
 * direction, which prevents background VMs from corrupting the host
 * clipboard through format round-trip garbling.
 */

#include "vm_clipboard.h"
#include "clipboard_file.h"
#include "../../tools/transport/asb_clipboard_temp.h"
#include "hcs_vm.h"
#include <shlobj.h>
#include <ole2.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

/* ---- HV socket address ---- */

#ifndef AF_HYPERV
#define AF_HYPERV       34
#endif
#ifndef HV_PROTOCOL_RAW
#define HV_PROTOCOL_RAW 1
#endif

#pragma pack(push, 1)
typedef struct {
    unsigned short Family;
    unsigned short Reserved;
    GUID VmId;
    GUID ServiceId;
} SOCKADDR_HV;
#pragma pack(pop)

/* Both superseded by hcs_service_guid(os_type, 5|6, ...) ??? kept for grep.
   Windows VMs reach byte-identical GUIDs via the helper. */
static const GUID CLIPBOARD_SERVICE_GUID =
    { 0xa5b0cafe, 0x0005, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };

static const GUID CLIPBOARD_READER_SERVICE_GUID =
    { 0xa5b0cafe, 0x0006, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };

/* ---- Wire protocol ---- */

#define CLIP_MAGIC          0x504C4341u
#define CLIP_READY_MAGIC    0x59444C43u

#define CLIP_MSG_FORMAT_LIST      1
#define CLIP_MSG_FORMAT_DATA_REQ  2
#define CLIP_MSG_FORMAT_DATA_RESP 3
#define CLIP_MSG_FILE_DATA        4
#define CLIP_MSG_FILE_LIST        5   /* host -> guest: file metadata for FileContents */
#define CLIP_MSG_FILE_DATA_REQ    6   /* guest -> host: request one file's bytes */
#define CLIP_MSG_PULL_LIST        7   /* host -> guest: re-send the current format list */
#define CLIP_MSG_HOST_CAPABILITY  8   /* host -> guest: host feature flags */
#define CLIP_MSG_PULL_HOST_LIST   9   /* guest -> host: re-send the current host list */
/* CLIP_MSG_SYNC_ENABLE = 12 (defined in header) */

/* Sent once on every reader-channel connection, immediately after READY.  A
   stock 0.1.14 guest logs "Unknown msg_type 8" and drains the 4-byte payload,
   so new host + old guest remains safe.  A new guest stays eager until it sees
   this message, which is how old host + new guest stays safe. */
#define CLIP_HOST_CAP_LAZY_FILES  0x00000001u

/* Appended to FORMAT_LIST by a new guest that will follow it with
   CLIP_MSG_FILE_LIST (guest->host lazy files).  Stock 0.1.14 hosts reject
   trailing bytes, so the guest only sends this after CLIP_MSG_HOST_CAPABILITY
   advertises CLIP_HOST_CAP_LAZY_FILES. */
#define CLIP_LAZY_MARKER          0x5A594C46u   /* "FLZY" */

#define CLIP_MAX_FORMATS    64
#define CLIP_MAX_PAYLOAD    (64 * 1024 * 1024)
#define CLIP_FILE_CHUNK     (1024 * 1024)
#define CLIP_MAX_META       4096
/* How long to wait for FILE_LIST after a guest promised it.  The guest walks
   the copied tree (disk I/O) before it can send the metadata, so this is
   generous; the socket closing is the real failure signal. */
#define CLIP_META_WAIT_MS   30000
/* Watchdog budgets for ONE pasted stream.  A stream can spend minutes queued
   behind earlier pastes (the wire carries one file at a time, and an abandoned
   paste is drained at wire speed), so these clocks only start when the stream
   actually owns the wire slot.  Before the first byte arrives a reconnect may
   still be in progress; once bytes flow, a minute without a single 1 MiB chunk
   means the guest is gone. */
#define CLIP_START_WAIT_MS  120000
/* A 60 s no-growth limit was too tight for 10-20 GB pastes over a VM socket:
   a slow guest disk or a busy host can pause a chunk for many minutes even
   though the link is alive.  The reader thread also records the last byte
   received on the wire, so this is only a hard hang detector now, not a
   throughput limit. */
#define CLIP_STALL_MS       600000
/* How long the reader thread waits for the FILE_DATA reply header after sending
   a request.  Receiving it is a local guest operation; two minutes means the
   guest (or the link) is wedged and the connection should be rebuilt. */
#define CLIP_REPLY_WAIT_MS  120000
/* How long the "accept the next guest list even while unfocused" token stays
   valid after the host asked the guest for a fresh list.  A new guest answers
   at once; an old one ignores message type 7, and the token must not outlive
   that reply or the focus gate would stay bypassed for the whole connection. */
#define CLIP_PULL_WAIT_MS   10000
#define SMALL_MAX           64

#define WM_CLIP_READER_APPLY (WM_APP + 11)

#pragma pack(push, 1)
typedef struct {
    UINT32 magic;
    UINT32 msg_type;
    UINT32 format;
    UINT32 data_size;
} ClipHeader;

typedef struct {
    UINT32 path_len;
    UINT64 file_size;
    UINT8  is_directory;
} ClipFileInfo;
#pragma pack(pop)

typedef struct {
    UINT   local_id;
    UINT   remote_id;
    BYTE  *data;
    UINT32 data_size;
    BOOL   is_hdrop;
} ClipFmtEntry;

/* File metadata advertised to the host by the guest (FILE_LIST).  Same wire
   shape as the host->guest metadata: relative name, size, attributes, dir. */
typedef struct {
    wchar_t name[MAX_PATH];
    UINT64  size;
    DWORD   attrs;
    int     is_dir;
} ClipMeta;

/* One entry of the host->guest file list that was actually advertised with the
   last FORMAT_LIST/FILE_LIST.  The same snapshot answers every later
   FILE_DATA_REQ, so the index the guest picked from its FileGroupDescriptorW
   always maps to the exact file that was described, even if the source tree
   changes between copy and paste. */
typedef struct {
    wchar_t full[MAX_PATH];
    wchar_t rel[MAX_PATH];
    UINT64  size;
    DWORD   attrs;
    int     is_dir;
} ClipFileSnap;

/* ---- Guest->host lazy FileContents (OLE data object) ---- */

typedef struct {
    UINT    fmt;
    HGLOBAL h;
    SIZE_T  size;
} ClipSmall;

typedef struct ClipDataObject ClipDataObject;

typedef struct ClipFCS {
    IStreamVtbl *lpVtbl;
    LONG         ref;
    int          index;
    int          id;               /* unique per IStream, for log correlation */
    UINT64       declared_size;
    UINT64       pos;
    int          is_dir;
    HANDLE       hFile;
    wchar_t      temp_path[MAX_PATH];
    wchar_t      name[MAX_PATH];   /* advertised name of this entry */
    LONG         gen;              /* request generation this stream owns */
    LONG         sharing_gen;      /* sharing generation the metadata came from */
    LONG         list_gen;         /* advertised guest list this stream came from */
    AsbClipboardTemp *temp;        /* private staging root for this stream */
    struct ClipFCS *next;          /* clip->lazy_streams (under xfer_cs) */
    int          started;
    int          finished;
    int          abandoned;        /* paste released this stream (under xfer_cs) */
    struct VmClipboardData *clip;
} ClipFCS;

struct ClipDataObject {
    IDataObjectVtbl *lpVtbl;
    LONG             ref;
    ClipSmall        smalls[SMALL_MAX];
    int              small_count;
    ClipMeta        *meta;
    int              meta_count;
    /* Sharing generation this snapshot came from.  A paste started after a
       toggle or reconnect must not stream from the old guest list. */
    LONG             generation;
    /* Monotonic guest-list epoch.  A new FORMAT_LIST (or a stale-request
       refresh) invalidates streams built from the previous advertisement even
       when sharing_generation has not changed. */
    LONG             list_gen;
    LONG             refresh_serial;  /* paste cycle that already pulled */
    struct VmClipboardData *clip;
};

/* ---- Instance data ---- */

struct VmClipboardData {
    GUID             runtime_id;
    wchar_t          os_type[32];  /* for picking the HV-socket service GUID variant */
    HWND             hwnd;
    volatile BOOL    stop;
    volatile BOOL    sync_enabled;
    /* Sharing is the master gate: focus (sync_enabled) may be on while the
       user has disabled clipboard sharing. Default TRUE, see create(). */
    volatile LONG    sharing_enabled;
    /* Bumped on every sharing toggle and on reconnect so a deferred lazy
       read can never use metadata captured under a previous generation. */
    volatile LONG    sharing_generation;

    VmClipboardLogFn log_fn;
    void            *log_ud;

    /* Writer channel (:0005 host->guest) */
    volatile SOCKET  writer_socket;
    volatile LONG    writer_suppress;
    HANDLE           writer_thread;
    CRITICAL_SECTION writer_cs;

    /* Push worker: every host->guest clipboard send happens on this thread so
       the UI thread never blocks on the socket. The socket is busy for the whole
       of a file transfer (the guest expects one un-interrupted byte stream), so
       a send from the UI thread would freeze the window for the length of the
       transfer - exactly when the user is waiting for a big file to arrive. */
    HANDLE           push_thread;
    HANDLE           push_event;      /* signalled when work is queued */
    volatile LONG    pending_sync;    /* -1 = nothing, 0 = disable, 1 = enable */
    volatile LONG    pending_push;    /* 1 = a FORMAT_LIST push is queued */

    /* GetClipboardSequenceNumber() of the clipboard content last pushed to the
       guest. An unchanged value means the guest already holds this content, so
       pushing it again would only make the guest delete its staged file and
       download it all over again. */
    volatile LONG    pushed_seq;
    volatile LONG    pushed_seq_valid;

    /* Paths captured while the last FORMAT_LIST was pushed. A guest that renders
       files lazily only asks for the bytes when the user pastes - possibly long
       after the list was sent. Streaming from this snapshot guarantees it gets
       the files it was told about, even if the host clipboard has changed since
       (and avoids re-reading somebody else's clipboard at paste time). */
    wchar_t          pushed_paths[CLIP_MAX_FORMATS][MAX_PATH];
    int              pushed_path_count;
    /* Flattened snapshot of the same push, in the exact order advertised to the
       guest.  Guards both fields. */
    ClipFileSnap    *file_snap;
    int              file_snap_count;
    /* Sharing generation the file_snap above was advertised in. */
    LONG             file_snap_generation;
    CRITICAL_SECTION pushed_paths_cs;

    /* Reader channel (:0006 guest->host) */
    volatile SOCKET  reader_socket;
    /* 1 only after the ready handshake on a live socket.  A paste that is
       waiting for a reconnect must not be counted as a stalled transfer. */
    volatile LONG    reader_link_up;
    volatile LONG    reader_suppress;
    HANDLE           reader_thread;
    CRITICAL_SECTION reader_cs;
    ClipFmtEntry     reader_fmts[CLIP_MAX_FORMATS];
    int              reader_fmt_count;
    int              reader_fetch_idx;
    /* Sharing generation of the last accepted guest FORMAT_LIST. */
    LONG             reader_generation;
    /* Increments on every accepted guest list and on a stale advertisement.
       It invalidates published data objects/IStreams from older lists. */
    volatile LONG    reader_list_gen;
    HGLOBAL          reader_hdrop;    /* eager CF_HDROP built from clip->temp */

    /* Guest->host lazy files: metadata sent right after FORMAT_LIST. */
    ClipMeta        *reader_meta;
    int              reader_meta_count;
    BOOL             reader_expect_meta;     /* guest promised a FILE_LIST */
    BOOL             reader_list_accepted;   /* last FORMAT_LIST was honoured */
    BOOL             reader_has_hdrop;
    BOOL             reader_files_requested; /* eager CF_HDROP fetch started */
    BOOL             reader_formats_done;
    ULONGLONG        reader_meta_deadline;   /* 0 = not waiting */
    volatile LONG    reader_want_eager;      /* OLE failed: fetch files eagerly */

    /* The advertised guest list no longer matches what the guest holds (a
       stale request was refused).  After the channel reconnects the host asks
       the guest to send its current list; otherwise every retry would keep
       failing against the old names/sizes until the user copied again. */
    volatile LONG    reader_pull_needed;
    volatile LONG    reader_pull_sent;       /* accept the next list even if
                                                sync is off (host asked for it) */
    ULONGLONG        reader_pull_deadline;   /* 0 = no request outstanding */
    /* The focus-bypass token is valid only in the generation that issued it. */
    LONG             reader_pull_generation;
    /* Harness only: keep the old "pull only after a mismatch" sequence. */
    volatile LONG    reader_no_pull_on_paste;
    /* Incremented after FILE_LIST replaces reader_meta, so a paste refresh
       never reads the old metadata between FORMAT_LIST and FILE_LIST. */
    volatile LONG    reader_meta_gen;
    /* Paste cycles.  A paste-time pull is limited to one per cycle, not one
       per list epoch: the guest can copy again while we are unfocused and the
       list epoch we last saw does not change.  A cycle ends when the last
       IStream created for it is released. */
    volatile LONG    reader_paste_serial;
    volatile LONG    reader_paste_streams;
    /* Epoch produced by the last paste-time pull.  Data objects built from it
       are already refreshed for that cycle. */
    LONG             reader_last_pulled_list_gen;
    /* One paste-time pull can be in flight while OLE makes re-entrant COM
       calls on another thread.  Those callers wait for this event instead of
       building a stream from the previous list's metadata. */
    volatile LONG    reader_refresh_active;
    volatile LONG    reader_refresh_cycle;
    volatile LONG    reader_refresh_thread;
    HANDLE           reader_refresh_event;
    CRITICAL_SECTION reader_refresh_cs;

    /* OLE STA worker: owns the guest->host data object.  The IDD display
       thread is MTA, and OleSetClipboard() only works on an STA. */
    HANDLE           ole_thread;
    HANDLE           ole_event;
    HANDLE           ole_done;
    HANDLE           ole_ready_evt;
    volatile LONG    ole_stop;
    IDataObject     *ole_object;
    volatile LONG    ole_apply_ok;

    /* One lazy file transfer at a time on the wire; each IStream owns its own
       staging file and generation so pastes that overlap cannot read each
       other's bytes. */
    CRITICAL_SECTION xfer_cs;
    HANDLE           xfer_event;
    BOOL             xfer_active;
    BOOL             xfer_done;
    BOOL             xfer_error;
    BOOL             xfer_cancel;   /* paste abandoned: drain, don't write */
    UINT64           xfer_total;
    wchar_t          xfer_path[MAX_PATH];   /* staging file of the active request */
    wchar_t          xfer_req_name[MAX_PATH];
    int              xfer_is_dir;
    volatile LONG    xfer_gen;
    volatile LONG    xfer_sharing_gen;      /* sharing generation of xfer_gen */
    volatile LONG    xfer_list_gen;         /* guest-list epoch of xfer_gen */
    HANDLE           xfer_hFile;            /* writer's handle into the staging file */
    ULONGLONG        xfer_last_rx;          /* last wire chunk received for xfer_gen */
    volatile LONG    file_req_pending;
    volatile LONG    file_req_idx;
    /* Every live lazy stream, so destroy can discard its private root even if
       the shell never releases it. */
    ClipFCS         *lazy_streams;

    /* v0.1.14 secure staging roots.  The eager root is published to the
       clipboard owner; lazy paste streams each get their own root so a list
       reset cannot delete a file an in-flight paste is still reading. */
    wchar_t          temp_parent[MAX_PATH];
    wchar_t          temp_dir[MAX_PATH];
    AsbClipboardTemp *temp;
};

/* ---- Logging ---- */

static void clip_log(VmClipboard clip, const wchar_t *fmt, ...)
{
    wchar_t buf[512];
    va_list ap;
    if (!clip || !clip->log_fn) return;
    va_start(ap, fmt);
    vswprintf_s(buf, 512, fmt, ap);
    va_end(ap);
    clip->log_fn(buf, clip->log_ud);
}

/* ---- Low-level I/O ---- */

static BOOL clip_recv_exact(SOCKET s, void *buf, int len)
{
    char *p = (char *)buf;
    int remaining = len;
    while (remaining > 0) {
        int n = recv(s, p, remaining, 0);
        if (n <= 0) return FALSE;
        p += n;
        remaining -= n;
    }
    return TRUE;
}

/* Unknown / rejected frames still have their declared payload drained in
   bounded chunks so an older peer stays in sync on the socket. */
static BOOL clip_drain_payload(SOCKET s, UINT32 size)
{
    BYTE skip[256];
    UINT32 remaining = size;
    while (remaining > 0) {
        int chunk = remaining > sizeof(skip) ? (int)sizeof(skip) : (int)remaining;
        if (!clip_recv_exact(s, skip, chunk)) return FALSE;
        remaining -= (UINT32)chunk;
    }
    return TRUE;
}

static BOOL clip_send_all(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int remaining = len;
    while (remaining > 0) {
        int n = send(s, p, remaining, 0);
        if (n <= 0) return FALSE;
        p += n;
        remaining -= n;
    }
    return TRUE;
}

/* A cancelled guest->host paste must not keep the next paste behind gigabytes
   of discarded body bytes.  Bring the reader channel down immediately: the
   guest's body send fails at once and it releases its serving slot, while the
   host reader reconnects and is ready for a freshly copied file.  SO_LINGER=0
   sends a reset instead of trying to flush the unsent body.  Old peers already
   treat a reader-channel disconnect as a transient reconnect. */
static void clip_break_reader_connection(VmClipboard clip)
{
    SOCKET old = (SOCKET)InterlockedExchangePointer(
        (PVOID volatile *)&clip->reader_socket, (PVOID)INVALID_SOCKET);
    if (old != INVALID_SOCKET) {
        LINGER linger;
        linger.l_onoff = 1;
        linger.l_linger = 0;
        setsockopt(old, SOL_SOCKET, SO_LINGER, (const char *)&linger, sizeof(linger));
        shutdown(old, SD_BOTH);
        closesocket(old);
    }
    InterlockedExchange(&clip->reader_link_up, 0);
}

static SOCKET clip_connect_hv(const GUID *vm_runtime_id, const GUID *service_guid, int timeout_ms)
{
    SOCKET s;
    SOCKADDR_HV addr;
    u_long nonblock;
    fd_set wfds, efds;
    struct timeval tv;
    DWORD sock_timeout;
    static const GUID zero_guid = {0};

    if (memcmp(vm_runtime_id, &zero_guid, sizeof(GUID)) == 0)
        return INVALID_SOCKET;

    s = socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;

    nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);

    memset(&addr, 0, sizeof(addr));
    addr.Family    = AF_HYPERV;
    addr.VmId      = *vm_runtime_id;
    addr.ServiceId = *service_guid;

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(s);
            return INVALID_SOCKET;
        }
        FD_ZERO(&wfds); FD_ZERO(&efds);
        FD_SET(s, &wfds); FD_SET(s, &efds);
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (select(0, NULL, &wfds, &efds, &tv) <= 0 || FD_ISSET(s, &efds)) {
            closesocket(s);
            return INVALID_SOCKET;
        }
    }

    nonblock = 0;
    ioctlsocket(s, FIONBIO, &nonblock);
    sock_timeout = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&sock_timeout, sizeof(sock_timeout));
    return s;
}

/* ---- Utility ---- */

/* Shell "file" formats.  A guest->host lazy list leaves these on the host
   clipboard; they must never be echoed back to the guest as ordinary formats
   (GetClipboardData cannot read them, and FileContents would re-download). */
static UINT g_cf_file_desc_w = 0;
static UINT g_cf_file_desc_a = 0;
static UINT g_cf_file_contents = 0;
static UINT g_cf_file_name_w = 0;
static UINT g_cf_file_name_a = 0;

static void clip_init_ole_formats(void)
{
    if (g_cf_file_desc_w) return;
    g_cf_file_desc_w   = RegisterClipboardFormatW(L"FileGroupDescriptorW");
    g_cf_file_desc_a   = RegisterClipboardFormatW(L"FileGroupDescriptor");
    g_cf_file_contents = RegisterClipboardFormatW(L"FileContents");
    g_cf_file_name_w   = RegisterClipboardFormatW(L"FileNameW");
    g_cf_file_name_a   = RegisterClipboardFormatW(L"FileName");
}

static BOOL clip_should_skip(UINT fmt)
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

static void clip_ensure_parent_dir(const wchar_t *file_path)
{
    wchar_t dir[MAX_PATH];
    wchar_t *p;
    wcscpy_s(dir, MAX_PATH, file_path);
    p = wcsrchr(dir, L'\\');
    if (!p) return;
    *p = L'\0';
    for (p = dir; *p; p++) {
        if (*p == L'\\' && p > dir && *(p - 1) != L':') {
            *p = L'\0';
            CreateDirectoryW(dir, NULL);
            *p = L'\\';
        }
    }
    CreateDirectoryW(dir, NULL);
}

static BOOL clip_path_is_safe(const wchar_t *rel_path)
{
    size_t length;
    if (!rel_path || !*rel_path) return FALSE;
    if (wcsstr(rel_path, L"..") || wcschr(rel_path, L':')) return FALSE;
    if (rel_path[0] == L'\\' || rel_path[0] == L'/') return FALSE;
    length = wcslen(rel_path);
    if (length > MAX_PATH - 50) return FALSE;
    return TRUE;
}

/* Strictly decode a UTF-16 relative path received from the guest. */
static BOOL clip_wire_name(const BYTE *bytes, UINT32 byte_len, wchar_t *out)
{
    UINT32 chars;

    if (!bytes || !out || byte_len == 0 || (byte_len % sizeof(wchar_t)) != 0 ||
        byte_len >= MAX_PATH * sizeof(wchar_t))
        return FALSE;
    chars = byte_len / sizeof(wchar_t);
    /* Callers may normalize in place, so tolerate exact overlap. */
    memmove(out, bytes, byte_len);
    out[chars] = L'\0';
    if (wcslen(out) != chars) return FALSE;   /* embedded NUL */
    return clip_path_is_safe(out);
}

/* Drop the current eager guest file root.  Never recursively delete a fixed
   %TEMP% directory: the secure temp helper owns the whole lifecycle. */
static void clip_eager_temp_reset(VmClipboard clip)
{
    if (!clip) return;
    if (clip->reader_hdrop) {
        GlobalFree(clip->reader_hdrop);
        clip->reader_hdrop = NULL;
    }
    asb_clipboard_temp_discard(clip->temp);
    clip->temp = NULL;
    clip->temp_dir[0] = L'\0';
}

/* ---- File transfer: host->guest (send files from host clipboard) ---- */

static BOOL clip_send_file_entry(VmClipboard clip, SOCKET s, const wchar_t *full_path,
                                 const wchar_t *rel_path, LONG generation)
{
    ClipHeader hdr;
    ClipFileInfo fi;
    DWORD attrs;
    UINT32 path_bytes;

    if (!clip->sharing_enabled || generation != clip->sharing_generation) return FALSE;
    if (!full_path || !*full_path || !clip_path_is_safe(rel_path)) return FALSE;
    attrs = GetFileAttributesW(full_path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return TRUE;

    path_bytes = (UINT32)(wcslen(rel_path) * sizeof(wchar_t));
    if (path_bytes >= MAX_PATH * sizeof(wchar_t)) return FALSE;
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

        if (!clip_send_all(s, &hdr, sizeof(hdr))) return FALSE;
        if (!clip_send_all(s, &fi, sizeof(fi))) return FALSE;
        if (path_bytes > 0 && !clip_send_all(s, rel_path, (int)path_bytes)) return FALSE;

        swprintf_s(search, MAX_PATH, L"%s\\*", full_path);
        h = FindFirstFileW(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child_full[MAX_PATH], child_rel[MAX_PATH];
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                swprintf_s(child_full, MAX_PATH, L"%s\\%s", full_path, fd.cFileName);
                swprintf_s(child_rel, MAX_PATH, L"%s\\%s", rel_path, fd.cFileName);
                if (!clip_send_file_entry(clip, s, child_full, child_rel, generation)) {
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

        if (!GetFileSizeEx(hFile, &size)) {
            HeapFree(GetProcessHeap(), 0, chunk);
            CloseHandle(hFile);
            return FALSE;
        }
        fi.file_size = (UINT64)size.QuadPart;
        fi.is_directory = 0;

        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = 0;
        hdr.data_size = (UINT32)sizeof(fi) + path_bytes;

        if (!clip_send_all(s, &hdr, sizeof(hdr)) ||
            !clip_send_all(s, &fi, sizeof(fi)) ||
            (path_bytes > 0 && !clip_send_all(s, rel_path, (int)path_bytes))) {
            HeapFree(GetProcessHeap(), 0, chunk);
            CloseHandle(hFile);
            return FALSE;
        }

        remaining = fi.file_size;
        while (remaining > 0) {
            DWORD to_read = remaining > CLIP_FILE_CHUNK ? CLIP_FILE_CHUNK : (DWORD)remaining;
            DWORD bytes_read;
            if (!clip->sharing_enabled || generation != clip->sharing_generation ||
                !ReadFile(hFile, chunk, to_read, &bytes_read, NULL) || bytes_read == 0) {
                HeapFree(GetProcessHeap(), 0, chunk);
                CloseHandle(hFile);
                return FALSE;
            }
            if (!clip->sharing_enabled || generation != clip->sharing_generation ||
                !clip_send_all(s, chunk, (int)bytes_read)) {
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

/* HDROP for guest->host files is built by clip_file_build_hdrop() from
   clipboard_file.c; no local DROPFILES builder is kept here. */

/* ---- Push queue ----
 *
 * The UI thread never talks to the clipboard socket directly: it queues the
 * request here and the push worker performs the send. The worker can afford
 * to wait for the socket (it is a background thread); the UI thread cannot,
 * because the socket is held for the whole of a file transfer.
 */

static void clip_queue_sync_enable(VmClipboard clip, BOOL enabled)
{
    InterlockedExchange(&clip->pending_sync, enabled ? 1 : 0);
    if (clip->push_event) SetEvent(clip->push_event);
}

static void clip_queue_push(VmClipboard clip)
{
    InterlockedExchange(&clip->pending_push, 1);
    if (clip->push_event) SetEvent(clip->push_event);
}

static BOOL clip_send_host_capability(VmClipboard clip, SOCKET s,
                                      const wchar_t *tag);

/* ---- Writer channel: send SYNC_ENABLE ---- */

static void clip_send_sync_enable(VmClipboard clip, BOOL enabled)
{
    ClipHeader hdr;
    UINT8 flag;
    SOCKET s = clip->writer_socket;
    if (s == INVALID_SOCKET) return;

    flag = enabled ? 1 : 0;
    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_SYNC_ENABLE;
    hdr.format = 0;
    hdr.data_size = 1;

    EnterCriticalSection(&clip->writer_cs);
    clip_send_all(s, &hdr, sizeof(hdr));
    clip_send_all(s, &flag, 1);
    LeaveCriticalSection(&clip->writer_cs);

    clip_log(clip, L"CLIP: Sent SYNC_ENABLE(%d) to guest.", (int)flag);
}

/* ---- Writer channel: send FORMAT_LIST ---- */

/* Capture the files that the FORMAT_LIST we are about to send advertises.
   Called while this thread holds the clipboard open. */
static void clip_snapshot_pushed_paths(VmClipboard clip)
{
    wchar_t paths[CLIP_MAX_FORMATS][MAX_PATH];
    int path_count = 0;
    HANDLE hData;

    hData = GetClipboardData(CF_HDROP);
    if (hData) {
        UINT file_count = DragQueryFileW((HDROP)hData, 0xFFFFFFFF, NULL, 0);
        UINT fi;
        if (file_count > CLIP_MAX_FORMATS) file_count = CLIP_MAX_FORMATS;
        for (fi = 0; fi < file_count; fi++)
            DragQueryFileW((HDROP)hData, fi, paths[path_count++], MAX_PATH);
    }

    EnterCriticalSection(&clip->pushed_paths_cs);
    if (path_count > 0)
        memcpy(clip->pushed_paths, paths, sizeof(paths[0]) * (size_t)path_count);
    clip->pushed_path_count = path_count;
    LeaveCriticalSection(&clip->pushed_paths_cs);
}

/* Flatten the pushed paths into a stable, fully-described list.  This is the
   single source of truth for both the FILE_LIST we advertise and the bodies we
   later stream on FILE_DATA_REQ, so an index can never point at a different
   file (even if the source tree changes between copy and paste).  Returns a
   heap array owned by the caller and stores its length in *out_count. */
static ClipFileSnap *clip_build_file_snap(VmClipboard clip, int *out_count)
{
    typedef struct { wchar_t full[MAX_PATH]; wchar_t rel[MAX_PATH]; } SItem;
    ClipFileSnap *out;
    SItem *stack;
    wchar_t paths[CLIP_MAX_FORMATS][MAX_PATH];
    int path_count = 0;
    int sp = 0, count = 0, pi;

    *out_count = 0;

    EnterCriticalSection(&clip->pushed_paths_cs);
    path_count = clip->pushed_path_count;
    if (path_count > 0)
        memcpy(paths, clip->pushed_paths, sizeof(paths[0]) * (size_t)path_count);
    LeaveCriticalSection(&clip->pushed_paths_cs);
    if (path_count <= 0) return NULL;

    out = (ClipFileSnap *)HeapAlloc(GetProcessHeap(), 0,
                                    sizeof(ClipFileSnap) * CLIP_MAX_META);
    stack = (SItem *)HeapAlloc(GetProcessHeap(), 0, sizeof(SItem) * 1024);
    if (!out || !stack) {
        if (out) HeapFree(GetProcessHeap(), 0, out);
        if (stack) HeapFree(GetProcessHeap(), 0, stack);
        return NULL;
    }

    for (pi = 0; pi < path_count; pi++) {
        if (sp < 1024) {
            wchar_t *bn;
            wcscpy_s(stack[sp].full, MAX_PATH, paths[pi]);
            bn = wcsrchr(paths[pi], L'\\');
            bn = bn ? bn + 1 : paths[pi];
            wcscpy_s(stack[sp].rel, MAX_PATH, bn);
            sp++;
        }
    }

    while (sp > 0 && count < CLIP_MAX_META) {
        SItem cur;
        sp--;
        cur = stack[sp];
        {
            DWORD attrs = GetFileAttributesW(cur.full);
            if (attrs == INVALID_FILE_ATTRIBUTES) continue;
            if (count < CLIP_MAX_META) {
                ClipFileSnap *d = &out[count];
                wcscpy_s(d->full, MAX_PATH, cur.full);
                wcscpy_s(d->rel, MAX_PATH, cur.rel);
                d->attrs = attrs;
                d->is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
                if (d->is_dir) {
                    d->size = 0;
                } else {
                    WIN32_FILE_ATTRIBUTE_DATA fad;
                    if (GetFileAttributesExW(cur.full, GetFileExInfoStandard, &fad))
                        d->size = ((UINT64)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
                    else
                        d->size = 0;
                }
                count++;
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
                WIN32_FIND_DATAW fd;
                wchar_t pattern[MAX_PATH];
                HANDLE h;
                _snwprintf_s(pattern, MAX_PATH, _TRUNCATE, L"%s\\*", cur.full);
                h = FindFirstFileW(pattern, &fd);
                if (h != INVALID_HANDLE_VALUE) {
                    do {
                        wchar_t child_full[MAX_PATH], child_rel[MAX_PATH];
                        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                        if (sp + 1 >= 1024) break;
                        _snwprintf_s(child_full, MAX_PATH, _TRUNCATE, L"%s\\%s", cur.full, fd.cFileName);
                        if (wcslen(cur.rel) + 1 + wcslen(fd.cFileName) < MAX_PATH)
                            _snwprintf_s(child_rel, MAX_PATH, _TRUNCATE, L"%s\\%s", cur.rel, fd.cFileName);
                        else
                            wcscpy_s(child_rel, MAX_PATH, fd.cFileName);
                        wcscpy_s(stack[sp].full, MAX_PATH, child_full);
                        wcscpy_s(stack[sp].rel, MAX_PATH, child_rel);
                        sp++;
                    } while (FindNextFileW(h, &fd));
                    FindClose(h);
                }
            }
        }
    }

    HeapFree(GetProcessHeap(), 0, stack);
    *out_count = count;
    return out;
}

static void clip_send_format_list_ex(VmClipboard clip, BOOL force_refresh)
{
    ClipHeader hdr;
    SOCKET s;
    UINT fmt;
    BYTE buf[16384];
    int offset = 4;
    UINT32 count = 0;
    DWORD seq;
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);

    s = clip->writer_socket;
    if (s == INVALID_SOCKET) return;
    if (!clip->sharing_enabled || (!force_refresh && !clip->sync_enabled)) return;

    /* GetClipboardSequenceNumber() changes every time the clipboard content
       changes. When it has not changed since the last push, the guest already
       holds this content - including the file it staged in its temp folder -
       so pushing it again would make the guest delete the staged file and
       download it all over again. That happened on every alt-tab back into
       the VM: focus regains re-pushed the clipboard, the guest wiped its
       temp dir on the format list and re-downloaded the file from scratch. */
    seq = GetClipboardSequenceNumber();
    if (!force_refresh && seq != 0 &&
        InterlockedCompareExchange(&clip->pushed_seq_valid, 0, 0) &&
        (LONG)seq == InterlockedCompareExchange(&clip->pushed_seq, 0, 0)) {
        clip_log(clip, L"CLIP: Clipboard unchanged (seq %u) - not re-pushing to guest.",
                 (unsigned)seq);
        return;
    }

    /* Another clipboard owner can hold the clipboard open for a moment (the
       UI thread applies guest content on the same clipboard). Retry briefly
       rather than dropping the push - the guest would not hear about this
       content until the next clipboard change. */
    {
        int attempt;
        for (attempt = 0; attempt < 10; attempt++) {
            if (OpenClipboard(clip->hwnd)) break;
            Sleep(20);
        }
        if (attempt == 10) return;
    }
    if (!clip->sharing_enabled || generation != clip->sharing_generation) {
        CloseClipboard();
        return;
    }

    {
        BOOL has_hdrop = IsClipboardFormatAvailable(CF_HDROP);
        fmt = 0;
        while ((fmt = EnumClipboardFormats(fmt)) != 0 && count < CLIP_MAX_FORMATS) {
            char name[256];
            int name_len = 0;

            if (clip_should_skip(fmt)) continue;
            if (has_hdrop && fmt != CF_HDROP) continue;

            if (fmt >= 0xC000)
                name_len = GetClipboardFormatNameA(fmt, name, sizeof(name));

            if (offset + 8 + name_len > 16384) break;

            *(UINT32 *)(buf + offset) = fmt;       offset += 4;
            *(UINT32 *)(buf + offset) = (UINT32)name_len; offset += 4;
            if (name_len > 0) {
                memcpy(buf + offset, name, name_len);
                offset += name_len;
            }
            count++;
        }
    }

    /* Re-read the sequence number now that we hold the clipboard: it now
       describes exactly the content we are about to push. Reading it before
       opening the clipboard left a window in which another application could
       have replaced the content, which would make us record a sequence
       number that does not match what we sent. */
    {
        DWORD cur = GetClipboardSequenceNumber();
        if (cur != 0) seq = cur;
    }

    /* Remember the advertised files while we still hold the clipboard. */
    clip_snapshot_pushed_paths(clip);

    CloseClipboard();

    if (!clip->sharing_enabled || generation != clip->sharing_generation) return;
    if (count == 0) return;

    *(UINT32 *)buf = count;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FORMAT_LIST;
    hdr.format = 0;
    hdr.data_size = (UINT32)offset;

    InterlockedExchange(&clip->reader_suppress, 1);

    EnterCriticalSection(&clip->writer_cs);
    clip_send_all(s, &hdr, sizeof(hdr));
    clip_send_all(s, buf, offset);
    LeaveCriticalSection(&clip->writer_cs);

    /* Remember what we pushed so the next focus change does not push it again. */
    InterlockedExchange(&clip->pushed_seq, (LONG)seq);
    InterlockedExchange(&clip->pushed_seq_valid, seq != 0);

    clip_log(clip, L"CLIP: Sent format list (%u formats) to guest.", count);

    /* Send file metadata (names + sizes) so a new guest can advertise the files
       as CFSTR_FILEDESCRIPTORW/CFSTR_FILECONTENTS and stream them on demand.
       Old guests ignore this message type. */
    {
        int entry_count = 0;
        ClipFileSnap *entries;

        if (!clip->sharing_enabled || generation != clip->sharing_generation) return;
        entries = clip_build_file_snap(clip, &entry_count);

        if (entries && entry_count > 0) {
            int bufcap = 1024 * 1024;
            BYTE *fbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bufcap);
            int off = 4;
            int i;
            int sent_count = 0;
            int committed = 0;

            if (fbuf) {
                *(UINT32 *)fbuf = (UINT32)entry_count;
                for (i = 0; i < entry_count && off < bufcap - 64; i++) {
                    UINT32 name_len;
                    if (!clip_path_is_safe(entries[i].rel)) break;
                    name_len = (UINT32)(wcslen(entries[i].rel) * sizeof(wchar_t));
                    if (off + 4 + (int)name_len + 8 + 4 + 1 > bufcap) break;
                    *(UINT32 *)(fbuf + off) = name_len; off += 4;
                    memcpy(fbuf + off, entries[i].rel, name_len); off += name_len;
                    *(UINT64 *)(fbuf + off) = entries[i].size; off += 8;
                    *(UINT32 *)(fbuf + off) = entries[i].attrs; off += 4;
                    fbuf[off++] = entries[i].is_dir ? 1 : 0;
                    sent_count = i + 1;
                }

                /* Publish exactly this list as the snapshot the request handler
                   serves from.  Committing it before the send means a request
                   that races the advertisement can never see the old list. */
                EnterCriticalSection(&clip->pushed_paths_cs);
                if (clip->file_snap) {
                    HeapFree(GetProcessHeap(), 0, clip->file_snap);
                    clip->file_snap = NULL;
                    clip->file_snap_count = 0;
                }
                clip->file_snap_generation = generation;
                if (sent_count > 0) {
                    clip->file_snap = entries;
                    clip->file_snap_count = sent_count;
                    entries = NULL;            /* owned by clip->file_snap */
                    committed = 1;
                }
                LeaveCriticalSection(&clip->pushed_paths_cs);

                if (committed && clip->sharing_enabled &&
                    generation == clip->sharing_generation) {
                    ClipHeader fhdr;
                    fhdr.magic = CLIP_MAGIC;
                    fhdr.msg_type = CLIP_MSG_FILE_LIST;
                    fhdr.format = 0;
                    fhdr.data_size = (UINT32)off;
                    EnterCriticalSection(&clip->writer_cs);
                    clip_send_all(s, &fhdr, sizeof(fhdr));
                    clip_send_all(s, fbuf, off);
                    LeaveCriticalSection(&clip->writer_cs);
                }
                HeapFree(GetProcessHeap(), 0, fbuf);
            }
        } else {
            /* No files pushed (or the walk failed): drop the old snapshot so a
               late FILE_DATA_REQ cannot be answered from a previous clipboard. */
            EnterCriticalSection(&clip->pushed_paths_cs);
            if (clip->file_snap) {
                HeapFree(GetProcessHeap(), 0, clip->file_snap);
                clip->file_snap = NULL;
                clip->file_snap_count = 0;
            }
            clip->file_snap_generation = 0;
            LeaveCriticalSection(&clip->pushed_paths_cs);
        }
        if (entries) HeapFree(GetProcessHeap(), 0, entries);
    }
}

static void clip_send_format_list(VmClipboard clip)
{
    clip_send_format_list_ex(clip, FALSE);
}

/* A guest paste can start while the AppSandbox window is unfocused.  In that
   state the host does not push clipboard changes, so the guest may still hold
   the previous (already cancelled) file list.  The guest asks for a one-shot
   refresh on the writer channel; temporarily enable sync so the guest accepts
   the frame, send the current host list, then restore the focus state. */
static void clip_resend_for_guest_paste(VmClipboard clip)
{
    BOOL was_sync = clip->sync_enabled;   /* volatile focus state */

    clip_log(clip, L"CLIP: Guest asked for the current clipboard list.");
    clip_send_sync_enable(clip, TRUE);
    clip_send_format_list_ex(clip, TRUE);
    if (!was_sync)
        clip_send_sync_enable(clip, FALSE);
}

/* ---- Push worker thread ---- */

static DWORD WINAPI clip_push_thread_proc(LPVOID param)
{
    VmClipboard clip = (VmClipboard)param;

    for (;;) {
        LONG sync;
        LONG push;

        WaitForSingleObject(clip->push_event, 250);
        if (clip->stop) break;

        /* Drain the queue. SYNC_ENABLE is always sent before the format list
           that depends on it, so the guest never sees a format list while
           its sync is still disabled. */
        for (;;) {
            sync = InterlockedExchange(&clip->pending_sync, -1);
            push = InterlockedExchange(&clip->pending_push, 0);
            if (sync < 0 && !push) break;

            if (sync >= 0)
                clip_send_sync_enable(clip, sync != 0 && clip->sharing_enabled);
            if (push && clip->sharing_enabled && clip->sync_enabled)
                clip_send_format_list(clip);
        }
    }

    clip->push_thread = NULL;
    return 0;
}

/* ---- Writer channel: handle DATA_REQ from guest ---- */

static BOOL clip_handle_data_request(VmClipboard clip, UINT fmt)
{
    ClipHeader hdr = { CLIP_MAGIC, CLIP_MSG_FORMAT_DATA_RESP, fmt, 0 };
    SOCKET s = clip->writer_socket;
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);
    BOOL sent = TRUE;

    if (s == INVALID_SOCKET) return FALSE;

    clip_log(clip, L"CLIP: Data request from guest for format %u.", fmt);

    /* Sharing off: do not serve any host clipboard data at all.  The caller
       drops the connection so the guest cannot wait on a reply forever. */
    if (!clip->sharing_enabled) return FALSE;

    /* Focus off: answer with an empty payload, as 0.1.14 did. */
    if (!clip->sync_enabled) {
        EnterCriticalSection(&clip->writer_cs);
        sent = clip_send_all(s, &hdr, sizeof(hdr));
        LeaveCriticalSection(&clip->writer_cs);
        return sent;
    }

    if (fmt == CF_HDROP) {
        wchar_t paths[CLIP_MAX_FORMATS][MAX_PATH];
        int path_count = 0;

        /* Serve the files this guest was told about, not whatever happens to be
           on the clipboard now: a lazy guest only asks for the bytes when the
           user pastes, which can be long after the FORMAT_LIST was pushed. */
        EnterCriticalSection(&clip->pushed_paths_cs);
        path_count = clip->pushed_path_count;
        if (path_count > 0)
            memcpy(paths, clip->pushed_paths, sizeof(paths[0]) * (size_t)path_count);
        LeaveCriticalSection(&clip->pushed_paths_cs);

        /* No snapshot (for example a guest from an older build requested data
           without a preceding push): fall back to the live clipboard. */
        if (path_count == 0 && OpenClipboard(NULL)) {
            HANDLE hData = GetClipboardData(CF_HDROP);
            if (hData) {
                HDROP hDrop = (HDROP)hData;
                UINT file_count = DragQueryFileW(hDrop, 0xFFFFFFFF, NULL, 0);
                UINT fi;
                if (file_count > CLIP_MAX_FORMATS) file_count = CLIP_MAX_FORMATS;
                for (fi = 0; fi < file_count; fi++)
                    DragQueryFileW(hDrop, fi, paths[path_count++], MAX_PATH);
            }
            CloseClipboard();
        }

        if (generation != clip->sharing_generation) return FALSE;

        if (path_count > 0) {
            int i;
            EnterCriticalSection(&clip->writer_cs);
            for (i = 0; i < path_count && sent; i++) {
                const wchar_t *path = paths[i];
                const wchar_t *name;
                name = wcsrchr(path, L'\\');
                name = name ? name + 1 : path;
                sent = clip_send_file_entry(clip, s, path, name, generation);
            }
            if (sent) sent = clip_send_all(s, &hdr, sizeof(hdr));
            LeaveCriticalSection(&clip->writer_cs);
            if (!clip->sharing_enabled || generation != clip->sharing_generation)
                sent = FALSE;
            return sent;
        }
        /* fall through: empty CF_HDROP response */
    } else if (OpenClipboard(NULL)) {
        HANDLE hData = GetClipboardData(fmt);
        void *ptr = hData ? GlobalLock(hData) : NULL;
        SIZE_T size = ptr ? GlobalSize(hData) : 0;
        DWORD sequence = GetClipboardSequenceNumber();

        if (!clip->sharing_enabled || generation != clip->sharing_generation) {
            if (ptr) GlobalUnlock(hData);
            CloseClipboard();
            return FALSE;
        }
        hdr.data_size = (ptr && size <= CLIP_MAX_PAYLOAD) ? (UINT32)size : 0;

        EnterCriticalSection(&clip->writer_cs);
        sent = clip_send_all(s, &hdr, sizeof(hdr));
        if (sent && hdr.data_size > 0)
            sent = clip_send_all(s, ptr, (int)hdr.data_size);
        LeaveCriticalSection(&clip->writer_cs);

        if (ptr) GlobalUnlock(hData);
        if (sequence)
            InterlockedCompareExchange(&clip->pushed_seq, (LONG)GetClipboardSequenceNumber(), (LONG)sequence);
        CloseClipboard();
        if (!clip->sharing_enabled || generation != clip->sharing_generation)
            sent = FALSE;
        return sent;
    }

    EnterCriticalSection(&clip->writer_cs);
    sent = clip_send_all(s, &hdr, sizeof(hdr));
    LeaveCriticalSection(&clip->writer_cs);
    return sent && clip->sharing_enabled && generation == clip->sharing_generation;
}

/* ---- Writer recv thread ---- */

/* Stream one file's bytes for a FileContents request. Flattens the pushed
   paths the same way the metadata list was flattened.  Replies are tagged
   with idx + 1 so the guest can tell this on-demand body apart from an eager
   CF_HDROP stream that may be interleaved on the same socket.  Returns FALSE
   when the connection must be torn down (cancel / send error). */
static BOOL clip_handle_file_data_request(VmClipboard clip, SOCKET s, UINT32 idx)
{
    ClipFileSnap e = {0};
    BOOL have = FALSE;
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);

    if (!clip->sharing_enabled) return FALSE;

    /* Serve from the exact snapshot that was advertised with FILE_LIST.  Do not
       re-walk the filesystem here: a file added/removed/renamed between copy and
       paste (or a different FindFirstFile order) would shift the index and make
       the guest receive bytes for a different file, which fails its name/size
       check and tears the whole session - and every other queued paste - down. */
    EnterCriticalSection(&clip->pushed_paths_cs);
    if (clip->file_snap_generation != generation) {
        /* Never serve a snapshot captured under a different sharing state. */
        LeaveCriticalSection(&clip->pushed_paths_cs);
        return FALSE;
    }
    if (!clip->file_snap && clip->pushed_path_count > 0) {
        /* Edge case: a request without an advertised list (for example a test
           harness, or a snapshot that failed to build).  Build it once and
           cache it so every index still maps consistently. */
        LeaveCriticalSection(&clip->pushed_paths_cs);
        {
            int n = 0;
            ClipFileSnap *snap = clip_build_file_snap(clip, &n);
            EnterCriticalSection(&clip->pushed_paths_cs);
            if (!clip->file_snap && snap && n > 0) {
                clip->file_snap = snap;
                clip->file_snap_count = n;
                clip->file_snap_generation = generation;
                snap = NULL;
            }
            LeaveCriticalSection(&clip->pushed_paths_cs);
            if (snap) HeapFree(GetProcessHeap(), 0, snap);
        }
        EnterCriticalSection(&clip->pushed_paths_cs);
    }
    if (clip->file_snap && (int)idx < clip->file_snap_count) {
        e = clip->file_snap[idx];
        have = TRUE;
    }
    LeaveCriticalSection(&clip->pushed_paths_cs);

    if (!clip->sharing_enabled || generation != clip->sharing_generation) return FALSE;

    if (!have) {
        /* Send empty response. */
        ClipFileInfo fi;
        ClipHeader hdr;
        BOOL ok;
        fi.path_len = 0; fi.file_size = 0; fi.is_directory = 0;
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = idx + 1;
        hdr.data_size = (UINT32)sizeof(fi);
        EnterCriticalSection(&clip->writer_cs);
        ok = clip_send_all(s, &hdr, sizeof(hdr)) &&
             clip_send_all(s, &fi, sizeof(fi));
        LeaveCriticalSection(&clip->writer_cs);
        return ok;
    }

    if (e.is_dir) {
        ClipFileInfo fi;
        ClipHeader hdr;
        UINT32 name_bytes = (UINT32)(wcslen(e.rel) * sizeof(wchar_t));
        BOOL ok;
        fi.path_len = name_bytes;
        fi.file_size = 0;
        fi.is_directory = 1;
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = idx + 1;
        hdr.data_size = (UINT32)sizeof(fi) + name_bytes;
        EnterCriticalSection(&clip->writer_cs);
        ok = clip_send_all(s, &hdr, sizeof(hdr)) &&
             clip_send_all(s, &fi, sizeof(fi)) &&
             (name_bytes == 0 || clip_send_all(s, e.rel, (int)name_bytes));
        LeaveCriticalSection(&clip->writer_cs);
        return ok;
    } else {
        HANDLE hFile = CreateFileW(e.full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        BYTE *chunk;
        UINT64 remaining;
        ClipFileInfo fi;
        ClipHeader hdr;
        UINT32 name_bytes = (UINT32)(wcslen(e.rel) * sizeof(wchar_t));
        BOOL ok;
        if (hFile == INVALID_HANDLE_VALUE) {
            fi.path_len = 0; fi.file_size = 0; fi.is_directory = 0;
            hdr.magic = CLIP_MAGIC;
            hdr.msg_type = CLIP_MSG_FILE_DATA;
            hdr.format = idx + 1;
            hdr.data_size = (UINT32)sizeof(fi);
            EnterCriticalSection(&clip->writer_cs);
            ok = clip_send_all(s, &hdr, sizeof(hdr)) &&
                 clip_send_all(s, &fi, sizeof(fi));
            LeaveCriticalSection(&clip->writer_cs);
            return ok;
        }
        /* Advertise the size the guest was told about so its validation always
           matches, even if the file grew since the list was built.  A file that
           shrank is a real error and stops the transfer below. */
        fi.path_len = name_bytes;
        fi.file_size = e.size;
        fi.is_directory = 0;
        hdr.magic = CLIP_MAGIC;
        hdr.msg_type = CLIP_MSG_FILE_DATA;
        hdr.format = idx + 1;
        hdr.data_size = (UINT32)sizeof(fi) + name_bytes;
        chunk = (BYTE *)HeapAlloc(GetProcessHeap(), 0, CLIP_FILE_CHUNK);
        remaining = fi.file_size;

        EnterCriticalSection(&clip->writer_cs);
        ok = clip_send_all(s, &hdr, sizeof(hdr)) &&
             clip_send_all(s, &fi, sizeof(fi)) &&
             (name_bytes == 0 || clip_send_all(s, e.rel, (int)name_bytes));
        while (ok && remaining > 0) {
            DWORD to_read = remaining > CLIP_FILE_CHUNK ? CLIP_FILE_CHUNK : (DWORD)remaining;
            DWORD bytes_read;
            if (!clip->sharing_enabled || generation != clip->sharing_generation ||
                !ReadFile(hFile, chunk, to_read, &bytes_read, NULL) || bytes_read == 0) {
                clip_log(clip, L"CLIP: File %u local read failed at %llu/%llu "
                               L"bytes (error %lu).",
                         idx, (unsigned long long)(fi.file_size - remaining),
                         (unsigned long long)fi.file_size, GetLastError());
                ok = FALSE;
                break;
            }
            if (!clip->sharing_enabled || generation != clip->sharing_generation ||
                !clip_send_all(s, chunk, (int)bytes_read)) {
                clip_log(clip, L"CLIP: File %u body send failed at %llu/%llu "
                               L"bytes (guest closed the connection).",
                         idx, (unsigned long long)(fi.file_size - remaining),
                         (unsigned long long)fi.file_size);
                ok = FALSE;
                break;
            }
            remaining -= bytes_read;
        }
        LeaveCriticalSection(&clip->writer_cs);
        if (chunk) HeapFree(GetProcessHeap(), 0, chunk);
        CloseHandle(hFile);
        if (!ok) {
            /* Cancelled / disconnected: stop the writer thread so the guest is
               not left waiting for the rest of the body. */
            return FALSE;
        }
    }

    return TRUE;
}

/* ==== Guest->host lazy files: OLE data object ==========================
 *
 * The reader thread parses FILE_LIST and never downloads the file bytes.
 * This data object is published with OleSetClipboard() on a dedicated STA
 * thread; when an application pastes, its IStream::Read asks the reader
 * thread for exactly one file, which streams it into a temp file as it
 * arrives.  The shell's own copy dialog supplies the progress bar.
 * ======================================================================= */

static IStreamVtbl       g_clip_fcs_vtbl;
static IEnumFORMATETCVtbl g_clip_enum_vtbl;
static IDataObjectVtbl   g_clip_do_vtbl;

/* Distinguishes the IStream objects created for overlapping pastes of the same
   file: every paste gets its own stream, all sharing one file index. */
static LONG              g_next_fcs_id;

/* ---------- IStream ---------- */

static HRESULT STDMETHODCALLTYPE ClipFCS_QueryInterface(IStream *this, REFIID riid, void **ppv)
{
    if (!ppv) return E_INVALIDARG;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = this;
        this->lpVtbl->AddRef(this);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ClipFCS_AddRef(IStream *this)
{
    return (ULONG)InterlockedIncrement(&((ClipFCS *)this)->ref);
}

/* A paste abandoned mid-body (the shell releases its IStream, or the user
   cancels) must not leave the next paste waiting while gigabytes of discarded
   bytes are drained.  Reset only the reader channel: the host reader reconnects
   in the background, and the guest drops this serve immediately, so a newly
   copied file can be pasted right away.  The writer channel (host->guest
   clipboard) is untouched.  See clip->xfer_cancel. */

static ULONG STDMETHODCALLTYPE ClipFCS_Release(IStream *this)
{
    ClipFCS *s = (ClipFCS *)this;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        int cancelled = 0;
        AsbClipboardTemp *temp;
        ClipFCS **link;

        /* Released before all of its bytes were consumed: this paste was
           abandoned (or failed).  Tell the reader thread to stop writing and
           reset the reader socket so the guest stops producing immediately.
           Deliberately does not require !finished: a stream that gave up after
           a stall still has a request in flight, and without the cancel the
           reader would download the whole body into a staging file nobody owns
           any more. */
        EnterCriticalSection(&s->clip->xfer_cs);
        s->abandoned = TRUE;
        if (s->started &&
            s->pos < s->declared_size &&
            s->gen == s->clip->xfer_gen &&
            s->clip->xfer_active && !s->clip->xfer_done) {
            s->clip->xfer_cancel = TRUE;
            cancelled = 1;
        }
        for (link = &s->clip->lazy_streams; *link; link = &(*link)->next) {
            if (*link == s) { *link = s->next; break; }
        }
        s->next = NULL;
        temp = s->temp;
        s->temp = NULL;
        LeaveCriticalSection(&s->clip->xfer_cs);

        /* Last stream of this paste is gone: close the refresh cycle.  A
           later paste may be a different copy even though the list epoch did
           not change while the AppSandbox window was unfocused. */
        if (InterlockedDecrement(&s->clip->reader_paste_streams) == 0)
            InterlockedIncrement(&s->clip->reader_paste_serial);

        clip_log(s->clip, L"CLIP-R: Released stream #%d (idx %d) gen=%ld "
                          L"pos=%llu/%llu started=%d finished=%d cancel=%d.",
                 s->id, s->index, (long)s->gen,
                 (unsigned long long)s->pos,
                 (unsigned long long)s->declared_size,
                 s->started ? 1 : 0, s->finished ? 1 : 0, cancelled);

        if (cancelled) {
            clip_log(s->clip, L"CLIP-R: Request %d abandoned; resetting the "
                              L"reader channel (writer stays up).", s->index);
            clip_break_reader_connection(s->clip);
        }

        if (s->hFile && s->hFile != INVALID_HANDLE_VALUE) CloseHandle(s->hFile);
        /* v0.1.14 secure staging: retire the private root instead of a raw
           DeleteFileW / recursive delete of a shared directory. */
        asb_clipboard_temp_discard(temp);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return r;
}

/* Pump posted messages for this thread.  The OLE data object lives in a
   single-threaded apartment, so while one stream's IStream::Read() waits we
   must keep dispatching COM calls for the other streams (otherwise both pastes
   freeze until the wire transfer finishes).  Never called while holding a lock. */

/* All ClipFCS calls arrive on the one OLE STA thread, so a plain counter is
   enough.  Read() pumps messages, and that pump can dispatch a second Read()
   for a queued stream: that nested call must NOT pump again, or it can block
   waiting for the single wire slot while the outer Read is itself blocked
   inside DispatchMessage -> an unbounded, unkillable stall.  One level of
   nesting is safe (the nested wait simply ends when the reader thread frees
   the slot), deeper is not. */
static int g_read_depth;

static void clip_pump_messages(void)
{
    MSG msg;

    if (g_read_depth > 1)
        return;

    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* Wait for the transfer event without starving the apartment: pump messages
   while waiting so that another stream's Read() can still be dispatched. */
static DWORD clip_wait_xfer(VmClipboard clip, DWORD ms)
{
    ULONGLONG deadline = GetTickCount64() + ms;

    for (;;) {
        DWORD remain, r;
        ULONGLONG now = GetTickCount64();

        if (now >= deadline) return WAIT_TIMEOUT;
        remain = (DWORD)(deadline - now);
        r = MsgWaitForMultipleObjects(1, &clip->xfer_event, FALSE, remain, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) return WAIT_OBJECT_0;
        if (r == WAIT_TIMEOUT) return WAIT_TIMEOUT;
        if (r == WAIT_OBJECT_0 + 1) clip_pump_messages();
        else return r;
    }
}

/* Remove a staging body that nobody will paste.  The secure root is retired by
   the owning IStream, but its collector only removes children whose handles are
   closed; a stalled/cancelled transfer still holds the writer handle here, so
   delete the file explicitly once that handle is no longer needed. */
static void clip_lazy_discard_staging(VmClipboard clip)
{
    if (clip->xfer_path[0]) {
        DeleteFileW(clip->xfer_path);
        clip->xfer_path[0] = L'\0';
    }
}

/* Free the single wire slot after a failed lazy staging setup.  Caller holds
   xfer_cs; the writer handle, if any, is closed here. */
static void clip_lazy_release_slot(VmClipboard clip, BOOL failed)
{
    if (clip->xfer_hFile && clip->xfer_hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(clip->xfer_hFile);
        clip->xfer_hFile = INVALID_HANDLE_VALUE;
    }
    if (failed) {
        clip->xfer_error = TRUE;
        clip_lazy_discard_staging(clip);
    }
    clip->xfer_done   = TRUE;
    clip->xfer_active = FALSE;
    InterlockedExchange(&clip->file_req_pending, 0);
}

/* A new guest clipboard list (or a stale-advertisement refresh) makes every
   published IStream from the old list unusable.  Streams check list_gen before
   claiming the wire, so queued pastes simply fail; the active one must also
   stop writing and drain its already-sent body. */
static void clip_lazy_cancel_stale(VmClipboard clip, const wchar_t *why)
{
    int cancelled = 0;

    EnterCriticalSection(&clip->xfer_cs);
    if (clip->xfer_active && !clip->xfer_done &&
        clip->xfer_list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0)) {
        clip->xfer_cancel = TRUE;
        cancelled = 1;
    }
    LeaveCriticalSection(&clip->xfer_cs);
    SetEvent(clip->xfer_event);
    if (cancelled)
        clip_log(clip, L"CLIP-R: Cancelled stale transfer (%ls).", why);
}

/* A paste can start while the AppSandbox window is unfocused, which is exactly
   when a new guest copy is suppressed by the focus gate.  Ask the guest for its
   current list once at paste time.  This uses the existing PULL_LIST focus
   bypass token; it never bypasses sharing_disabled.  Returns the new list epoch
   or 0 when there was no usable refresh. */
static LONG clip_reader_pull_list_for_paste(VmClipboard clip)
{
    LONG list_before, list_after;
    LONG meta_before, meta_after;
    int i;

    if (!clip->sharing_enabled || clip->stop || clip->sync_enabled ||
        !clip->reader_thread ||
        InterlockedCompareExchange(&clip->reader_no_pull_on_paste, 0, 0))
        return 0;

    list_before = InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
    meta_before = InterlockedCompareExchange(&clip->reader_meta_gen, 0, 0);
    InterlockedExchange(&clip->reader_pull_needed, 1);

    for (i = 0; i < 6000; i++) {          /* up to 60 s, 10 ms steps */
        list_after = InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
        meta_after = InterlockedCompareExchange(&clip->reader_meta_gen, 0, 0);
        if ((list_after != list_before && meta_after != meta_before) || clip->stop)
            break;
        Sleep(10);
    }
    list_after = InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
    meta_after = InterlockedCompareExchange(&clip->reader_meta_gen, 0, 0);
    if (list_after == list_before || meta_after == meta_before) {
        clip_log(clip, L"CLIP-R: Paste refresh timed out; using advertised list.");
        return 0;
    }
    return list_after;
}

/* Retarget a still-unstarted IStream to the refreshed guest list. */
static void clip_reader_refresh_for_paste(VmClipboard clip, ClipFCS *s)
{
    LONG list_after;

    if (!s || s->finished || s->started ||
        s->list_gen == InterlockedCompareExchange(&clip->reader_list_gen, 0, 0))
        return;

    list_after = clip_reader_pull_list_for_paste(clip);
    if (!list_after)
        return;

    EnterCriticalSection(&clip->reader_cs);
    if (s->index >= 0 && s->index < clip->reader_meta_count) {
        wcscpy_s(s->name, MAX_PATH, clip->reader_meta[s->index].name);
        s->declared_size = clip->reader_meta[s->index].size;
        s->is_dir        = clip->reader_meta[s->index].is_dir;
        s->list_gen      = list_after;
        clip_log(clip, L"CLIP-R: Retargeted paste to current guest list: "
                       L"'%ls' (%llu bytes).", s->name,
                 (unsigned long long)s->declared_size);
    } else {
        s->finished = 1;
        clip_log(clip, L"CLIP-R: Current guest list has no entry %d; "
                       L"refusing paste.", s->index);
    }
    LeaveCriticalSection(&clip->reader_cs);
}

/* Copy the reader's current metadata into a data object whose list epoch
   already matches it.  Caller holds reader_cs.  Used both for paste-time
   refresh and to avoid replacing an object the shell is still querying. */
static void clip_do_refresh_meta_locked(ClipDataObject *d)
{
    ClipMeta *meta = NULL;
    VmClipboard clip = d->clip;

    if (clip->reader_meta_count > 0) {
        meta = (ClipMeta *)HeapAlloc(GetProcessHeap(), 0,
                                     sizeof(ClipMeta) * (size_t)clip->reader_meta_count);
        if (!meta) return;
        memcpy(meta, clip->reader_meta,
               sizeof(ClipMeta) * (size_t)clip->reader_meta_count);
    }
    if (d->meta) HeapFree(GetProcessHeap(), 0, d->meta);
    d->meta = meta;
    d->meta_count = clip->reader_meta_count;
    d->list_gen = InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
    d->generation = clip->reader_generation;
}

/* The shell reads FileGroupDescriptorW before it asks for FileContents.  If we
   only retarget the IStream later, Explorer still copies the old name and size
   from the descriptor it already cached.  Refresh the data object itself on
   first COM access, so both the descriptor and the stream describe the file the
   guest actually copied. */
static void clip_do_refresh_for_paste(ClipDataObject *d)
{
    VmClipboard clip;
    LONG cycle, list_after, now;
    BOOL applied = FALSE;
    BOOL claimed = FALSE;

    if (!d || !(clip = d->clip) || clip->sync_enabled)
        return;
    cycle = InterlockedCompareExchange(&clip->reader_paste_serial, 0, 0);

    /* Claim the cycle before waiting: COM can re-enter through the message
       pump while the pull is in progress.  The counter rolls when the paste's
       streams are released, so the next paste is free to pull again. */
    for (;;) {
        DWORD owner;
        EnterCriticalSection(&clip->reader_refresh_cs);
        if (!clip->reader_refresh_active) {
            if (d->refresh_serial == cycle) {
                LeaveCriticalSection(&clip->reader_refresh_cs);
                return;
            }
            clip->reader_refresh_active = 1;
            clip->reader_refresh_cycle = cycle;
            clip->reader_refresh_thread = (LONG)GetCurrentThreadId();
            if (clip->reader_refresh_event)
                ResetEvent(clip->reader_refresh_event);
            d->refresh_serial = cycle;
            LeaveCriticalSection(&clip->reader_refresh_cs);
            claimed = TRUE;
            break;
        }
        owner = (DWORD)clip->reader_refresh_thread;
        LeaveCriticalSection(&clip->reader_refresh_cs);
        if (owner == GetCurrentThreadId())
            return;
        /* Another thread is pulling this paste's list.  Serving the object now
           would hand the shell the previous list's name and size, so wait for
           the refreshed metadata before building an IStream. */
        if (clip->reader_refresh_event)
            WaitForSingleObject(clip->reader_refresh_event,
                                CLIP_PULL_WAIT_MS + 5000);
    }
    if (!claimed)
        return;

    list_after = clip_reader_pull_list_for_paste(clip);
    if (list_after) {
        EnterCriticalSection(&clip->reader_cs);
        now = InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
        if (now == list_after && clip->reader_meta_count > 0) {
            clip_do_refresh_meta_locked(d);
            applied = (d->list_gen == now && d->meta_count == clip->reader_meta_count);
        }
        LeaveCriticalSection(&clip->reader_cs);

        if (applied)
            clip_log(clip, L"CLIP-R: Refreshed advertised files at paste time "
                          L"(%d entries).", d->meta_count);
        else
            clip_log(clip, L"CLIP-R: Could not refresh advertised files at paste time.");
    }

    EnterCriticalSection(&clip->reader_refresh_cs);
    clip->reader_refresh_active = 0;
    LeaveCriticalSection(&clip->reader_refresh_cs);
    if (clip->reader_refresh_event) SetEvent(clip->reader_refresh_event);
}

/* Claim the single wire slot and create this stream's own secure staging root.
   Creating it here (not on the reader thread) means a newer request can never
   overwrite the path of an older stream that has not opened its file yet. */
static BOOL clip_lazy_start_request(VmClipboard clip, ClipFCS *s)
{
    wchar_t tmp[MAX_PATH];
    const wchar_t *root;
    HANDLE hf, serve;
    LONG gen;
    ULONGLONG deadline = GetTickCount64() + 600000;  /* bound a wedged guest */

    if (!clip->sharing_enabled || s->sharing_gen != clip->sharing_generation ||
        s->list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0))
        return FALSE;

    clip_reader_refresh_for_paste(clip, s);
    if (s->finished || !clip->sharing_enabled ||
        s->sharing_gen != clip->sharing_generation ||
        s->list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0))
        return FALSE;

    for (;;) {
        if (!clip->sharing_enabled || s->sharing_gen != clip->sharing_generation ||
            s->list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0))
            return FALSE;
        EnterCriticalSection(&clip->xfer_cs);
        /* A reentrant Read can reach this point after another frame on the
           same stream already consumed the whole body (the OLE STA dispatches
           calls while Read pumps).  Starting a second transfer for a stream
           that is already complete would download the file again into a file
           nobody will read, and hold the wire against the next paste. */
        if (s->pos >= s->declared_size) {
            LeaveCriticalSection(&clip->xfer_cs);
            return TRUE;
        }
        if (!clip->xfer_active) {
            /* The paste was abandoned while this stream was still queued:
               do not claim the wire and download a file nobody will read. */
            if (s->abandoned) {
                LeaveCriticalSection(&clip->xfer_cs);
                return FALSE;
            }
            clip->xfer_active = TRUE;
            clip->xfer_done   = FALSE;
            clip->xfer_error  = FALSE;
            clip->xfer_cancel = FALSE;
            clip->xfer_total  = s->declared_size;
            clip->xfer_last_rx = GetTickCount64();
            gen = InterlockedIncrement(&clip->xfer_gen);
            s->gen = gen;
            clip->xfer_sharing_gen = s->sharing_gen;
            clip->xfer_list_gen    = s->list_gen;
            /* Mark it started while holding the lock so a concurrent Release
               cancels the transfer instead of racing the creation of the
               staging file. */
            s->started = 1;
            clip->xfer_is_dir = s->is_dir;
            wcscpy_s(clip->xfer_req_name, MAX_PATH, s->name);
            LeaveCriticalSection(&clip->xfer_cs);
            break;
        }
        LeaveCriticalSection(&clip->xfer_cs);
        if (clip->stop || GetTickCount64() >= deadline) return FALSE;
        clip_wait_xfer(clip, 200);
    }

    if (!s->temp) s->temp = asb_clipboard_temp_create(clip->temp_parent);
    root = s->temp ? asb_clipboard_temp_path(s->temp) : NULL;
    if (!clip->sharing_enabled || s->sharing_gen != clip->sharing_generation ||
        s->list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0) ||
        !root || wcslen(root) + 40 >= MAX_PATH ||
        _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s\\file_%d_%ld.bin",
                     root, s->index, (long)gen) < 0)
        goto fail;

    hf = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) goto fail;
    s->hFile = hf;
    wcscpy_s(s->temp_path, MAX_PATH, tmp);

    /* Released between the claim and the request: give the slot back now so
       the next paste does not wait for a body nobody asked for. */
    EnterCriticalSection(&clip->xfer_cs);
    if (s->abandoned) {
        LeaveCriticalSection(&clip->xfer_cs);
        CloseHandle(hf);
        s->hFile = INVALID_HANDLE_VALUE;
        s->temp_path[0] = L'\0';
        EnterCriticalSection(&clip->xfer_cs);
        clip_lazy_discard_staging(clip);
        clip_lazy_release_slot(clip, FALSE);
        LeaveCriticalSection(&clip->xfer_cs);
        SetEvent(clip->xfer_event);
        return FALSE;
    }
    LeaveCriticalSection(&clip->xfer_cs);

    /* The reader thread needs its own *file object*, not a DuplicateHandle:
       a duplicate shares one file pointer with the stream, and the stream
       seeks around while the body is being written, so the writer would land
       at the reader's offset and corrupt the staged data.  Reopen by path
       instead.  The secure temp root stays alive until the stream is released. */
    serve = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (serve == INVALID_HANDLE_VALUE) {
        clip_log(clip, L"CLIP-R: Stream %d: cannot reopen staging file "
                       L"'%ls' (%lu).", s->index, tmp, GetLastError());
        CloseHandle(hf);
        s->hFile = INVALID_HANDLE_VALUE;
        s->temp_path[0] = L'\0';
        goto fail;
    }

    EnterCriticalSection(&clip->xfer_cs);
    clip->xfer_hFile = serve;
    wcscpy_s(clip->xfer_path, MAX_PATH, tmp);
    InterlockedExchange(&clip->file_req_idx, (LONG)s->index);
    InterlockedExchange(&clip->file_req_pending, 1);
    LeaveCriticalSection(&clip->xfer_cs);
    return TRUE;

fail:
    EnterCriticalSection(&clip->xfer_cs);
    clip_lazy_release_slot(clip, TRUE);
    LeaveCriticalSection(&clip->xfer_cs);
    SetEvent(clip->xfer_event);
    return FALSE;
}
/* Hold an extra reference for the duration of Read so a cancel delivered
   while we are waiting cannot free the stream underneath the call. */
static HRESULT STDMETHODCALLTYPE ClipFCS_Read(IStream *this, void *pv, ULONG cb, ULONG *pcbRead);

static HRESULT STDMETHODCALLTYPE clip_fcs_read_impl(IStream *this, void *pv, ULONG cb, ULONG *pcbRead)
{
    ClipFCS *s = (ClipFCS *)this;
    VmClipboard clip = s->clip;
    DWORD got = 0;
    UINT64 last_size = 0;
    ULONGLONG last_rx;
    ULONGLONG last_progress;

    if (pcbRead) *pcbRead = 0;
    if (cb == 0) return S_OK;

    /* Sharing may have been toggled (or the guest reconnected) after this
       data object was published.  Its deferred file list is no longer valid. */
    if (!clip->sharing_enabled || s->sharing_gen != clip->sharing_generation ||
        s->list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0)) {
        s->finished = 1;
        return E_ACCESSDENIED;
    }

    if (s->declared_size == 0) {
        s->finished = 1;
        return S_FALSE;
    }

    if (!s->started) {
        if (!clip_lazy_start_request(clip, s)) { s->finished = 1; return E_FAIL; }
    }
    if (!s->hFile || s->hFile == INVALID_HANDLE_VALUE) { s->finished = 1; return E_FAIL; }

    /* The progress clock starts when this stream owns the wire slot, not when
       the caller entered Read.  A paste queued behind two 5 GB transfers can
       legitimately wait minutes in clip_lazy_start_request; starting the
       watchdog earlier made it report "stalled: pos=0" the instant it was
       finally served. */
    last_progress = GetTickCount64();
    last_rx = clip->xfer_last_rx;

    for (;;) {
        LARGE_INTEGER fsz;
        UINT64 avail;
        int done, error, abandoned;
        ULONGLONG now;

        /* The reader thread writes this stream's private file, so its size is
           the authoritative byte count; no shared progress counter. */
        if (!GetFileSizeEx(s->hFile, &fsz)) { s->finished = 1; return E_FAIL; }
        avail = (UINT64)fsz.QuadPart;

        EnterCriticalSection(&clip->xfer_cs);
        abandoned = s->abandoned;
        if (s->gen == clip->xfer_gen) {
            done  = clip->xfer_done;
            error = clip->xfer_error;
        } else {
            /* A newer request claimed the slot: this body already finished. */
            done  = 1;
            error = (avail < s->declared_size) ? 1 : 0;
        }
        LeaveCriticalSection(&clip->xfer_cs);

        if (s->pos < avail && s->pos < s->declared_size) {
            UINT64 n = avail - s->pos;
            LARGE_INTEGER off;
            if (n > cb) n = cb;
            off.QuadPart = (LONGLONG)s->pos;
            if (!SetFilePointerEx(s->hFile, off, NULL, FILE_BEGIN)) { s->finished = 1; return E_FAIL; }
            if (!ReadFile(s->hFile, pv, (DWORD)n, &got, NULL)) { s->finished = 1; return E_FAIL; }
            s->pos += got;
            if (pcbRead) *pcbRead = got;
            return got ? S_OK : E_FAIL;
        }

        if (s->pos >= s->declared_size) {
            s->finished = 1;
            return S_FALSE;
        }

        if (abandoned) {
            /* The paste was abandoned: the reader thread is draining the rest
               of the body, but nobody will read this stream again.  Leave now
               instead of waiting for the inactivity watchdog. */
            s->finished = 1;
            return S_FALSE;
        }

        if (done) {
            clip_log(clip, L"CLIP-R: Stream #%d (idx %d, gen %ld) ended: "
                           L"pos=%llu/%llu avail=%llu error=%d.",
                     s->id, s->index, (long)s->gen,
                     (unsigned long long)s->pos,
                     (unsigned long long)s->declared_size,
                     (unsigned long long)avail, error);
            s->finished = 1;
            return error ? E_FAIL : S_FALSE;
        }

        /* A paste must never hang: fail if the clipboard is shutting down or
           the guest stopped sending chunks (VM gone mid-transfer). */
        now = GetTickCount64();
        /* Wire progress counts too: the file size can lag briefly while the
           reader thread is inside WriteFile, but bytes are still arriving. */
        if (avail != last_size || clip->xfer_last_rx != last_rx) {
            last_size = avail;
            last_rx = clip->xfer_last_rx;
            last_progress = now;
        } else if (!clip->reader_link_up) {
            /* The link is being re-established; no request can be served
               until the handshake completes, so this is waiting, not a
               stalled transfer.  Keep the paste alive instead of failing it
               for the duration of a reconnect. */
            last_progress = now;
        } else {
            ULONGLONG limit = (avail == 0) ? CLIP_START_WAIT_MS : CLIP_STALL_MS;

            if (clip->stop || now - last_progress >= limit) {
                clip_log(clip, L"CLIP-R: Stream #%d (idx %d, gen %ld) stalled: "
                               L"pos=%llu avail=%llu declared=%llu "
                               L"rx_idle=%llu link=%d stop=%d.",
                         s->id, s->index, (long)s->gen,
                         (unsigned long long)s->pos,
                         (unsigned long long)avail,
                         (unsigned long long)s->declared_size,
                         (unsigned long long)(now - clip->xfer_last_rx),
                         (int)InterlockedCompareExchange(&clip->reader_link_up, 0, 0),
                         clip->stop ? 1 : 0);
                s->finished = 1;
                return E_FAIL;
            }
        }

        clip_wait_xfer(clip, 1000);
    }
}

/* Hold an extra reference for the duration of Read so a cancel delivered
   while we are waiting cannot free the stream underneath the call. */
static HRESULT STDMETHODCALLTYPE ClipFCS_Read(IStream *this, void *pv, ULONG cb, ULONG *pcbRead)
{
    IStream *s = this;
    HRESULT hr;

    s->lpVtbl->AddRef(s);
    /* Nested Reads are expected and normal here: Read pumps messages while it
       waits, so a second overlapping paste starts its own Read inside the
       first one.  They are separate IStream objects and share nothing; logging
       every reentry filled the user-visible log with noise. */
    g_read_depth++;
    hr = clip_fcs_read_impl(this, pv, cb, pcbRead);
    g_read_depth--;
    s->lpVtbl->Release(s);
    return hr;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Write(IStream *this, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)this; (void)pv; (void)cb;
    if (pcbWritten) *pcbWritten = 0;
    return STG_E_ACCESSDENIED;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Seek(IStream *this, LARGE_INTEGER dlibMove,
                                              DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    ClipFCS *s = (ClipFCS *)this;
    LONGLONG base, np;

    switch (dwOrigin) {
    case STREAM_SEEK_SET: base = 0; break;
    case STREAM_SEEK_CUR: base = (LONGLONG)s->pos; break;
    case STREAM_SEEK_END: base = (LONGLONG)s->declared_size; break;
    default: return STG_E_INVALIDFUNCTION;
    }
    np = base + dlibMove.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (UINT64)np;
    if (plibNewPosition) plibNewPosition->QuadPart = (ULONGLONG)np;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_SetSize(IStream *this, ULARGE_INTEGER libNewSize)
{
    (void)this; (void)libNewSize;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_CopyTo(IStream *this, IStream *pstm, ULARGE_INTEGER cb,
                                                 ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{
    ClipFCS *s = (ClipFCS *)this;
    BYTE buf[64 * 1024];
    UINT64 left = cb.QuadPart;
    UINT64 rd = 0, wr = 0;

    if (pcbRead) pcbRead->QuadPart = 0;
    if (pcbWritten) pcbWritten->QuadPart = 0;

    if (cb.QuadPart == 0) {
        if (s->declared_size > s->pos) left = s->declared_size - s->pos;
        else left = ~(UINT64)0;
    }

    while (left > 0) {
        ULONG want = left > sizeof(buf) ? (ULONG)sizeof(buf) : (ULONG)left;
        ULONG got = 0, written = 0;
        HRESULT rh = ClipFCS_Read(this, buf, want, &got);
        if (FAILED(rh)) return rh;
        if (got == 0) break;
        rd += got;
        {
            HRESULT wh = pstm->lpVtbl->Write(pstm, buf, got, &written);
            if (FAILED(wh)) return wh;
        }
        wr += written;
        left -= got;
        /* The read result, not the write result, says whether the source
           ended.  A short read that is not S_FALSE just means "more to come". */
        if (rh == S_FALSE) break;
    }

    if (pcbRead) pcbRead->QuadPart = rd;
    if (pcbWritten) pcbWritten->QuadPart = wr;
    if (wr != rd)
        clip_log(s->clip, L"CLIP-R: Stream %d CopyTo wrote %llu of %llu bytes.",
                 s->index, (unsigned long long)wr, (unsigned long long)rd);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Commit(IStream *this, DWORD grfCommitFlags)
{
    (void)this; (void)grfCommitFlags;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Revert(IStream *this)
{
    (void)this;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_LockRegion(IStream *this, ULARGE_INTEGER libOffset,
                                                    ULARGE_INTEGER cb, DWORD dwLockType)
{
    (void)this; (void)libOffset; (void)cb; (void)dwLockType;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_UnlockRegion(IStream *this, ULARGE_INTEGER libOffset,
                                                      ULARGE_INTEGER cb, DWORD dwLockType)
{
    (void)this; (void)libOffset; (void)cb; (void)dwLockType;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Stat(IStream *this, STATSTG *pstatstg, DWORD grfStatFlag)
{
    ClipFCS *s = (ClipFCS *)this;
    (void)grfStatFlag;
    if (!pstatstg) return E_INVALIDARG;
    ZeroMemory(pstatstg, sizeof(*pstatstg));
    pstatstg->type = STGTY_STREAM;
    pstatstg->cbSize.QuadPart = s->declared_size;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipFCS_Clone(IStream *this, IStream **ppstm)
{
    (void)this;
    if (ppstm) *ppstm = NULL;
    return E_NOTIMPL;
}

/* ---------- IEnumFORMATETC ---------- */

typedef struct {
    IEnumFORMATETCVtbl *lpVtbl;
    LONG ref;
    FORMATETC *items;
    int count;
    int pos;
} ClipEnum;

static HRESULT STDMETHODCALLTYPE ClipEnum_QueryInterface(IEnumFORMATETC *this, REFIID riid, void **ppv)
{
    if (!ppv) return E_INVALIDARG;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumFORMATETC)) {
        *ppv = this;
        this->lpVtbl->AddRef(this);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ClipEnum_AddRef(IEnumFORMATETC *this)
{
    return (ULONG)InterlockedIncrement(&((ClipEnum *)this)->ref);
}

static ULONG STDMETHODCALLTYPE ClipEnum_Release(IEnumFORMATETC *this)
{
    ClipEnum *e = (ClipEnum *)this;
    ULONG r = (ULONG)InterlockedDecrement(&e->ref);
    if (r == 0) {
        if (e->items) HeapFree(GetProcessHeap(), 0, e->items);
        HeapFree(GetProcessHeap(), 0, e);
    }
    return r;
}

static HRESULT STDMETHODCALLTYPE ClipEnum_Next(IEnumFORMATETC *this, ULONG celt,
                                               FORMATETC *rgelt, ULONG *pceltFetched)
{
    ClipEnum *e = (ClipEnum *)this;
    ULONG n = 0;

    if (!rgelt) return E_INVALIDARG;
    while (n < celt && e->pos < e->count)
        rgelt[n++] = e->items[e->pos++];
    if (pceltFetched) *pceltFetched = n;
    return (n == celt) ? S_OK : S_FALSE;
}

static HRESULT STDMETHODCALLTYPE ClipEnum_Skip(IEnumFORMATETC *this, ULONG celt)
{
    ClipEnum *e = (ClipEnum *)this;
    e->pos += (int)celt;
    if (e->pos > e->count) e->pos = e->count;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipEnum_Reset(IEnumFORMATETC *this)
{
    ((ClipEnum *)this)->pos = 0;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipEnum_Clone(IEnumFORMATETC *this, IEnumFORMATETC **ppenum)
{
    ClipEnum *e = (ClipEnum *)this;
    ClipEnum *c;

    if (!ppenum) return E_INVALIDARG;
    *ppenum = NULL;
    c = (ClipEnum *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ClipEnum));
    if (!c) return E_OUTOFMEMORY;
    c->items = (FORMATETC *)HeapAlloc(GetProcessHeap(), 0, sizeof(FORMATETC) * (size_t)e->count);
    if (!c->items && e->count > 0) { HeapFree(GetProcessHeap(), 0, c); return E_OUTOFMEMORY; }
    if (e->count > 0) memcpy(c->items, e->items, sizeof(FORMATETC) * (size_t)e->count);
    c->lpVtbl = &g_clip_enum_vtbl;
    c->ref = 1;
    c->count = e->count;
    c->pos = e->pos;
    *ppenum = (IEnumFORMATETC *)c;
    return S_OK;
}

/* ---------- IDataObject ---------- */

static HRESULT STDMETHODCALLTYPE ClipDO_QueryInterface(IDataObject *this, REFIID riid, void **ppv)
{
    if (!ppv) return E_INVALIDARG;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = this;
        this->lpVtbl->AddRef(this);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ClipDO_AddRef(IDataObject *this)
{
    return (ULONG)InterlockedIncrement(&((ClipDataObject *)this)->ref);
}

static ULONG STDMETHODCALLTYPE ClipDO_Release(IDataObject *this)
{
    ClipDataObject *d = (ClipDataObject *)this;
    ULONG r = (ULONG)InterlockedDecrement(&d->ref);
    if (r == 0) {
        int i;
        for (i = 0; i < d->small_count; i++)
            if (d->smalls[i].h) GlobalFree(d->smalls[i].h);
        if (d->meta) HeapFree(GetProcessHeap(), 0, d->meta);
        HeapFree(GetProcessHeap(), 0, d);
    }
    return r;
}

static HRESULT STDMETHODCALLTYPE ClipDO_GetData(IDataObject *this, FORMATETC *pformatetc,
                                                STGMEDIUM *pmedium)
{
    ClipDataObject *d = (ClipDataObject *)this;
    int i;

    /* Refresh before the shell reads the descriptor.  Otherwise it caches the
       cancelled file's name/size even if the IStream is retargeted later. */
    clip_do_refresh_for_paste(d);

    /* A sharing toggle OR a newer guest list invalidates every deferred lazy
       stream: otherwise a paste started after the guest copied something else
       could ask for the old index and receive the new file's bytes. */
    if (!d->clip->sharing_enabled || d->generation != d->clip->sharing_generation ||
        d->list_gen != InterlockedCompareExchange(&d->clip->reader_list_gen, 0, 0))
        return E_ACCESSDENIED;

    if (!pformatetc || !pmedium) return E_INVALIDARG;
    ZeroMemory(pmedium, sizeof(*pmedium));
    if (pformatetc->dwAspect != DVASPECT_CONTENT) return DV_E_DVASPECT;

    if (pformatetc->cfFormat == g_cf_file_desc_w && (pformatetc->tymed & TYMED_HGLOBAL)) {
        SIZE_T size = sizeof(FILEGROUPDESCRIPTORW) +
                      (d->meta_count > 0
                           ? (SIZE_T)(d->meta_count - 1) * sizeof(FILEDESCRIPTORW)
                           : 0);
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size);
        FILEGROUPDESCRIPTORW *fgd;

        if (!h) return E_OUTOFMEMORY;
        fgd = (FILEGROUPDESCRIPTORW *)GlobalLock(h);
        if (!fgd) { GlobalFree(h); return E_OUTOFMEMORY; }
        fgd->cItems = (UINT)d->meta_count;
        for (i = 0; i < d->meta_count; i++) {
            FILEDESCRIPTORW *fd = &fgd->fgd[i];
            fd->dwFlags = FD_ATTRIBUTES | FD_PROGRESSUI |
                          (d->meta[i].is_dir ? 0 : FD_FILESIZE);
            fd->dwFileAttributes = d->meta[i].is_dir
                                       ? FILE_ATTRIBUTE_DIRECTORY
                                       : (d->meta[i].attrs & 0xFFFF);
            fd->nFileSizeLow  = (DWORD)(d->meta[i].size & 0xFFFFFFFF);
            fd->nFileSizeHigh = (DWORD)(d->meta[i].size >> 32);
            lstrcpynW(fd->cFileName, d->meta[i].name, ARRAYSIZE(fd->cFileName));
        }
        GlobalUnlock(h);
        pmedium->tymed = TYMED_HGLOBAL;
        pmedium->hGlobal = h;
        return S_OK;
    }

    if (pformatetc->cfFormat == g_cf_file_contents && (pformatetc->tymed & TYMED_ISTREAM)) {
        ClipFCS *s;
        i = pformatetc->lindex;
        if (i < 0 || i >= d->meta_count) return DV_E_LINDEX;
        clip_log(d->clip, L"CLIP-R: Shell asked for FileContents %d '%ls' (%llu bytes).",
                 i, d->meta[i].name, (unsigned long long)d->meta[i].size);
        s = (ClipFCS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ClipFCS));
        if (!s) return E_OUTOFMEMORY;
        s->lpVtbl = &g_clip_fcs_vtbl;
        s->ref = 1;
        s->index = i;
        s->id = (int)InterlockedIncrement(&g_next_fcs_id);
        s->declared_size = d->meta[i].size;
        s->is_dir = d->meta[i].is_dir;
        wcscpy_s(s->name, MAX_PATH, d->meta[i].name);
        s->hFile = INVALID_HANDLE_VALUE;
        s->sharing_gen = d->generation;
        s->list_gen = d->list_gen;
        s->clip = d->clip;
        /* Keep this paste alive until the shell releases the IStream.  The
           counter is what ends a refresh cycle, so a second paste with an
           unchanged guest list can still ask for the current list. */
        InterlockedIncrement(&d->clip->reader_paste_streams);
        /* Track the stream so destroy can retire its secure root even if the
           shell never releases the IStream. */
        EnterCriticalSection(&d->clip->xfer_cs);
        s->next = d->clip->lazy_streams;
        d->clip->lazy_streams = s;
        LeaveCriticalSection(&d->clip->xfer_cs);
        pmedium->tymed = TYMED_ISTREAM;
        pmedium->pstm = (IStream *)s;
        return S_OK;
    }

    for (i = 0; i < d->small_count; i++) {
        if (d->smalls[i].fmt == pformatetc->cfFormat && (pformatetc->tymed & TYMED_HGLOBAL)) {
            SIZE_T sz = d->smalls[i].size;
            HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, sz);
            void *src, *dst;

            if (!h) return E_OUTOFMEMORY;
            src = GlobalLock(d->smalls[i].h);
            dst = GlobalLock(h);
            if (src && dst) memcpy(dst, src, sz);
            if (src) GlobalUnlock(d->smalls[i].h);
            if (dst) GlobalUnlock(h);
            if (!src || !dst) { GlobalFree(h); return E_OUTOFMEMORY; }
            pmedium->tymed = TYMED_HGLOBAL;
            pmedium->hGlobal = h;
            return S_OK;
        }
    }

    return DV_E_FORMATETC;
}

static HRESULT STDMETHODCALLTYPE ClipDO_GetDataHere(IDataObject *this, FORMATETC *pformatetc,
                                                    STGMEDIUM *pmedium)
{
    (void)this; (void)pformatetc; (void)pmedium;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipDO_QueryGetData(IDataObject *this, FORMATETC *pformatetc)
{
    ClipDataObject *d = (ClipDataObject *)this;
    int i;

    clip_do_refresh_for_paste(d);

    if (!pformatetc) return E_INVALIDARG;
    if (pformatetc->dwAspect != DVASPECT_CONTENT) return DV_E_DVASPECT;

    if (pformatetc->cfFormat == g_cf_file_desc_w && (pformatetc->tymed & TYMED_HGLOBAL))
        return S_OK;

    if (pformatetc->cfFormat == g_cf_file_contents && (pformatetc->tymed & TYMED_ISTREAM)) {
        if (pformatetc->lindex < 0 || pformatetc->lindex >= d->meta_count)
            return DV_E_LINDEX;
        return S_OK;
    }

    for (i = 0; i < d->small_count; i++) {
        if (pformatetc->cfFormat == d->smalls[i].fmt && (pformatetc->tymed & TYMED_HGLOBAL))
            return S_OK;
    }

    return DV_E_FORMATETC;
}

static HRESULT STDMETHODCALLTYPE ClipDO_GetCanonicalFormatEtc(IDataObject *this,
                                                              FORMATETC *pformatectIn,
                                                              FORMATETC *pformatetcOut)
{
    (void)this;
    if (!pformatectIn || !pformatetcOut) return E_INVALIDARG;
    *pformatetcOut = *pformatectIn;
    pformatetcOut->ptd = NULL;
    return DATA_S_SAMEFORMATETC;
}

static HRESULT STDMETHODCALLTYPE ClipDO_SetData(IDataObject *this, FORMATETC *pformatetc,
                                                STGMEDIUM *pmedium, BOOL fRelease)
{
    (void)this; (void)pformatetc; (void)pmedium; (void)fRelease;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE ClipDO_EnumFormatEtc(IDataObject *this, DWORD dwDirection,
                                                      IEnumFORMATETC **ppenumFormatEtc)
{
    ClipDataObject *d = (ClipDataObject *)this;
    ClipEnum *e;
    FORMATETC *items;
    int total, i, n = 0;

    clip_do_refresh_for_paste(d);

    if (!ppenumFormatEtc) return E_INVALIDARG;
    *ppenumFormatEtc = NULL;
    if (dwDirection != DATADIR_GET) return E_NOTIMPL;

    total = 1 + d->meta_count + d->small_count;
    items = (FORMATETC *)HeapAlloc(GetProcessHeap(), 0, sizeof(FORMATETC) * (size_t)total);
    if (!items) return E_OUTOFMEMORY;

    ZeroMemory(&items[n], sizeof(FORMATETC));
    items[n].cfFormat = (CLIPFORMAT)g_cf_file_desc_w;
    items[n].dwAspect = DVASPECT_CONTENT;
    items[n].lindex   = -1;
    items[n].tymed    = TYMED_HGLOBAL;
    n++;

    for (i = 0; i < d->meta_count; i++) {
        ZeroMemory(&items[n], sizeof(FORMATETC));
        items[n].cfFormat = (CLIPFORMAT)g_cf_file_contents;
        items[n].dwAspect = DVASPECT_CONTENT;
        items[n].lindex   = i;
        items[n].tymed    = TYMED_ISTREAM;
        n++;
    }

    for (i = 0; i < d->small_count; i++) {
        ZeroMemory(&items[n], sizeof(FORMATETC));
        items[n].cfFormat = (CLIPFORMAT)d->smalls[i].fmt;
        items[n].dwAspect = DVASPECT_CONTENT;
        items[n].lindex   = -1;
        items[n].tymed    = TYMED_HGLOBAL;
        n++;
    }

    e = (ClipEnum *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ClipEnum));
    if (!e) { HeapFree(GetProcessHeap(), 0, items); return E_OUTOFMEMORY; }
    e->lpVtbl = &g_clip_enum_vtbl;
    e->ref = 1;
    e->items = items;
    e->count = n;
    *ppenumFormatEtc = (IEnumFORMATETC *)e;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ClipDO_DAdvise(IDataObject *this, FORMATETC *pformatetc,
                                                DWORD advf, IAdviseSink *pAdvSink,
                                                DWORD *pdwConnection)
{
    (void)this; (void)pformatetc; (void)advf; (void)pAdvSink;
    if (pdwConnection) *pdwConnection = 0;
    return OLE_E_ADVISENOTSUPPORTED;
}

static HRESULT STDMETHODCALLTYPE ClipDO_DUnadvise(IDataObject *this, DWORD dwConnection)
{
    (void)this; (void)dwConnection;
    return OLE_E_ADVISENOTSUPPORTED;
}

static HRESULT STDMETHODCALLTYPE ClipDO_EnumDAdvise(IDataObject *this, IEnumSTATDATA **ppenumAdvise)
{
    (void)this;
    if (ppenumAdvise) *ppenumAdvise = NULL;
    return OLE_E_ADVISENOTSUPPORTED;
}

static IStreamVtbl g_clip_fcs_vtbl = {
    ClipFCS_QueryInterface, ClipFCS_AddRef, ClipFCS_Release,
    ClipFCS_Read, ClipFCS_Write, ClipFCS_Seek, ClipFCS_SetSize, ClipFCS_CopyTo,
    ClipFCS_Commit, ClipFCS_Revert, ClipFCS_LockRegion, ClipFCS_UnlockRegion,
    ClipFCS_Stat, ClipFCS_Clone
};

static IEnumFORMATETCVtbl g_clip_enum_vtbl = {
    ClipEnum_QueryInterface, ClipEnum_AddRef, ClipEnum_Release,
    ClipEnum_Next, ClipEnum_Skip, ClipEnum_Reset, ClipEnum_Clone
};

static IDataObjectVtbl g_clip_do_vtbl = {
    ClipDO_QueryInterface, ClipDO_AddRef, ClipDO_Release,
    ClipDO_GetData, ClipDO_GetDataHere, ClipDO_QueryGetData,
    ClipDO_GetCanonicalFormatEtc, ClipDO_SetData, ClipDO_EnumFormatEtc,
    ClipDO_DAdvise, ClipDO_DUnadvise, ClipDO_EnumDAdvise
};

/* Build a data object from the current reader list.  Caller holds reader_cs. */
static ClipDataObject *clip_do_build(VmClipboard clip)
{
    ClipDataObject *d;
    int i;

    d = (ClipDataObject *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ClipDataObject));
    if (!d) return NULL;
    d->lpVtbl = &g_clip_do_vtbl;
    d->ref = 1;
    d->clip = clip;
    d->generation = clip->reader_generation;
    d->list_gen = (LONG)InterlockedCompareExchange(&clip->reader_list_gen, 0, 0);
    /* A data object created from the answer to our pull has already refreshed
       this paste; any other object is free to pull on first COM access. */
    d->refresh_serial = -1;
    if (d->list_gen == InterlockedCompareExchange(&clip->reader_last_pulled_list_gen,
                                                  0, 0))
        d->refresh_serial = InterlockedCompareExchange(&clip->reader_paste_serial, 0, 0);

    if (clip->reader_meta_count > 0) {
        d->meta = (ClipMeta *)HeapAlloc(GetProcessHeap(), 0,
                                        sizeof(ClipMeta) * (size_t)clip->reader_meta_count);
        if (!d->meta) { HeapFree(GetProcessHeap(), 0, d); return NULL; }
        memcpy(d->meta, clip->reader_meta,
               sizeof(ClipMeta) * (size_t)clip->reader_meta_count);
        d->meta_count = clip->reader_meta_count;
    }

    for (i = 0; i < clip->reader_fmt_count && d->small_count < SMALL_MAX; i++) {
        HGLOBAL h;
        void *p;
        if (clip->reader_fmts[i].is_hdrop) continue;
        if (!clip->reader_fmts[i].data || clip->reader_fmts[i].data_size == 0) continue;
        h = GlobalAlloc(GMEM_MOVEABLE, clip->reader_fmts[i].data_size);
        if (!h) continue;
        p = GlobalLock(h);
        if (!p) { GlobalFree(h); continue; }
        memcpy(p, clip->reader_fmts[i].data, clip->reader_fmts[i].data_size);
        GlobalUnlock(h);
        d->smalls[d->small_count].fmt  = clip->reader_fmts[i].local_id;
        d->smalls[d->small_count].h    = h;
        d->smalls[d->small_count].size = clip->reader_fmts[i].data_size;
        d->small_count++;
    }

    return d;
}

/* Runs on the OLE STA thread. */
static void clip_ole_apply_lazy(VmClipboard clip)
{
    ClipDataObject *d;
    IDataObject *obj;
    HRESULT hr;
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);

    if (!clip->sharing_enabled || generation != clip->reader_generation) {
        InterlockedExchange(&clip->ole_apply_ok, 0);
        return;
    }

    EnterCriticalSection(&clip->reader_cs);
    /* A paste-time pull already retargeted the object Explorer is querying to
       this exact list epoch.  Calling OleSetClipboard() again mid-query makes
       the shell drop the paste, so refresh the published object in place. */
    if (clip->reader_meta_count > 0 && clip->ole_object &&
        ((ClipDataObject *)clip->ole_object)->generation == generation &&
        ((ClipDataObject *)clip->ole_object)->list_gen ==
            InterlockedCompareExchange(&clip->reader_list_gen, 0, 0)) {
        ClipDataObject *cur = (ClipDataObject *)clip->ole_object;
        int count;

        clip_do_refresh_meta_locked(cur);
        count = cur->meta_count;
        LeaveCriticalSection(&clip->reader_cs);
        InterlockedExchange(&clip->ole_apply_ok, 1);
        clip_log(clip, L"CLIP-R: Refreshed current clipboard object instead of "
                       L"replacing it (%d entries).", count);
        return;
    }
    d = (clip->reader_meta_count > 0) ? clip_do_build(clip) : NULL;
    LeaveCriticalSection(&clip->reader_cs);

    if (!clip->sharing_enabled || generation != clip->sharing_generation) {
        if (d) d->lpVtbl->Release((IDataObject *)d);
        InterlockedExchange(&clip->ole_apply_ok, 0);
        return;
    }

    if (!d) {
        InterlockedExchange(&clip->ole_apply_ok, 0);
        return;
    }

    obj = (IDataObject *)d;
    hr = OleSetClipboard(obj);
    if (SUCCEEDED(hr)) {
        if (clip->ole_object) clip->ole_object->lpVtbl->Release(clip->ole_object);
        clip->ole_object = obj;                 /* keep our reference */
        InterlockedExchange(&clip->ole_apply_ok, 1);
        clip_log(clip, L"CLIP-R: Advertised %d file(s) via FileContents (lazy).",
                 d->meta_count);
        {
            int li;
            for (li = 0; li < d->meta_count && li < 8; li++)
                clip_log(clip, L"CLIP-R:   [%d] '%ls' %llu bytes%s",
                         li, d->meta[li].name,
                         (unsigned long long)d->meta[li].size,
                         d->meta[li].is_dir ? L" (dir)" : L"");
            if (d->meta_count > 8)
                clip_log(clip, L"CLIP-R:   ... and %d more.", d->meta_count - 8);
        }
    } else {
        obj->lpVtbl->Release(obj);
        InterlockedExchange(&clip->ole_apply_ok, 0);
        clip_log(clip, L"CLIP-R: OleSetClipboard failed (0x%08lX); falling back to eager files.",
                 (unsigned long)hr);
    }
}

static DWORD WINAPI clip_ole_thread_proc(LPVOID param)
{
    VmClipboard clip = (VmClipboard)param;
    MSG msg;
    HRESULT hr;

    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    hr = OleInitialize(NULL);
    if (FAILED(hr))
        clip_log(clip, L"CLIP-R: OleInitialize failed (0x%08lX).", (unsigned long)hr);
    SetEvent(clip->ole_ready_evt);

    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(1, &clip->ole_event, FALSE, INFINITE, QS_ALLINPUT);
        if (InterlockedCompareExchange(&clip->ole_stop, 0, 0)) break;

        if (r == WAIT_OBJECT_0) {
            clip_ole_apply_lazy(clip);
            SetEvent(clip->ole_done);
        } else if (r == WAIT_OBJECT_0 + 1) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        } else {
            break;
        }
    }

    if (SUCCEEDED(hr)) {
        if (clip->ole_object) {
            if (OleIsCurrentClipboard(clip->ole_object) == S_OK)
                OleSetClipboard(NULL);
            clip->ole_object->lpVtbl->Release(clip->ole_object);
            clip->ole_object = NULL;
        }
        OleUninitialize();
    }
    return 0;
}

static BOOL clip_writer_handle_message(VmClipboard clip, SOCKET s, const ClipHeader *hdr)
{
    /* Sharing off: accept no clipboard traffic at all.  Drain the frame and
       drop the link; the guest reconnects when sharing is enabled again. */
    if (!clip->sharing_enabled) {
        clip_drain_payload(s, hdr->data_size);
        return FALSE;
    }

    switch (hdr->msg_type) {
    case CLIP_MSG_FORMAT_DATA_REQ:
        if (hdr->data_size != 0) return FALSE;
        return clip_handle_data_request(clip, hdr->format);
    case CLIP_MSG_FILE_DATA_REQ: {
        /* Guest requests one file's bytes (FileContents). hdr->data_size carries
           exactly the 4-byte index into the pushed (flattened) file list. */
        UINT32 idx = 0;
        if (hdr->data_size != 4) return FALSE;
        if (!clip_recv_exact(s, &idx, 4)) return FALSE;
        return clip_handle_file_data_request(clip, s, idx);
    }
    case CLIP_MSG_PULL_HOST_LIST:
        /* New guest, paste while unfocused: re-advertise the host clipboard
           even though the normal focus-gated push is suppressed. */
        if (hdr->data_size != 0) return FALSE;
        clip_resend_for_guest_paste(clip);
        return TRUE;
    default:
        return clip_drain_payload(s, hdr->data_size);
    }
}

static DWORD WINAPI clip_writer_thread_proc(LPVOID param)
{
    VmClipboard clip = (VmClipboard)param;
    SOCKET s;
    ClipHeader hdr;

    for (;;) {
        s = clip->writer_socket;

        while (!clip->stop) {
            if (!clip_recv_exact(s, &hdr, sizeof(hdr))) break;
            if (hdr.magic != CLIP_MAGIC) break;
            if (!clip_writer_handle_message(clip, s, &hdr)) break;
        }

        /* Atomically claim the socket so the writer thread and clip_stop()
           never double-close the same handle (App Verifier invalid-handle). */
        {
            SOCKET old = (SOCKET)InterlockedExchangePointer(
                (PVOID volatile *)&clip->writer_socket, (PVOID)INVALID_SOCKET);
            if (old != INVALID_SOCKET) closesocket(old);
        }

        if (clip->stop) break;

        while (!clip->stop) {
            int wait;
            SOCKET ws;
            for (wait = 0; wait < 3000 && !clip->stop; wait += 500)
                Sleep(500);
            if (clip->stop) break;

            { GUID svc; hcs_service_guid(clip->os_type, 5, &svc);
              ws = clip_connect_hv(&clip->runtime_id, &svc, 2000); }
            if (ws != INVALID_SOCKET) {
                UINT32 ready_magic = 0;
                if (clip_recv_exact(ws, &ready_magic, sizeof(ready_magic)) &&
                    ready_magic == CLIP_READY_MAGIC) {
                    DWORD no_timeout = 0;
                    setsockopt(ws, SOL_SOCKET, SO_RCVTIMEO, (char *)&no_timeout, sizeof(no_timeout));
                    /* The writer socket is also used by the guest's paste-time
                       PULL_HOST_LIST.  Advertise the same capability here so a
                       new guest knows an unanswered type 9 really is an old
                       host (and can skip the wait) instead of timing out. */
                    if (!clip_send_host_capability(clip, ws, L"CLIP:")) {
                        closesocket(ws);
                        for (wait = 0; wait < 3000 && !clip->stop; wait += 500)
                            Sleep(500);
                        continue;
                    }
                    clip->writer_socket = ws;
                    clip_log(clip, L"CLIP: Writer reconnected (GUID :0005).");
                    /* The guest side restarted, so it lost its clipboard and
                       the file it had staged. Invalidate every deferred read
                       from the old link and force a fresh push even if the
                       host clipboard has not changed since the last one. */
                    InterlockedIncrement(&clip->sharing_generation);
                    InterlockedExchange(&clip->pushed_seq_valid, 0);
                    EnterCriticalSection(&clip->pushed_paths_cs);
                    clip->file_snap_generation = 0;
                    LeaveCriticalSection(&clip->pushed_paths_cs);
                    if (clip->sharing_enabled && clip->sync_enabled) {
                        clip_queue_sync_enable(clip, TRUE);
                        clip_queue_push(clip);
                    } else {
                        clip_queue_sync_enable(clip, FALSE);
                    }
                    break;
                }
                closesocket(ws);
            }
        }

        if (clip->stop) break;
    }

    clip->writer_thread = NULL;
    return 0;
}

/* ---- Reader channel: file data receive ---- */

static BOOL clip_reader_recv_file_data(VmClipboard clip, SOCKET s, const ClipHeader *hdr)
{
    ClipFileInfo fi;
    wchar_t rel_path[MAX_PATH], full_path[MAX_PATH];
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);

    if (!clip->sharing_enabled || generation != clip->reader_generation) return FALSE;
    if (hdr->data_size < sizeof(fi) || hdr->data_size > 16384) return FALSE;
    if (!clip_recv_exact(s, &fi, sizeof(fi))) return FALSE;

    if (fi.path_len == 0 || fi.path_len >= MAX_PATH * sizeof(wchar_t) ||
        (fi.path_len % sizeof(wchar_t)) != 0 ||
        hdr->data_size != sizeof(fi) + fi.path_len ||
        fi.is_directory > 1 || (fi.is_directory && fi.file_size))
        return FALSE;

    if (!clip_recv_exact(s, rel_path, (int)fi.path_len)) return FALSE;
    if (!clip_wire_name((const BYTE *)rel_path, fi.path_len, rel_path)) return FALSE;

    if (!clip->temp) {
        const wchar_t *root;
        clip->temp = asb_clipboard_temp_create(clip->temp_parent);
        if (!clip->temp) return FALSE;
        root = asb_clipboard_temp_path(clip->temp);
        if (!root || wcslen(root) >= MAX_PATH) return FALSE;
        wcscpy_s(clip->temp_dir, MAX_PATH, root);
    }
    if (wcslen(clip->temp_dir) + wcslen(rel_path) + 2 > MAX_PATH) return FALSE;
    if (swprintf_s(full_path, MAX_PATH, L"%s\\%s", clip->temp_dir, rel_path) < 0)
        return FALSE;

    if (fi.is_directory) {
        clip_ensure_parent_dir(full_path);
        CreateDirectoryW(full_path, NULL);
        return TRUE;
    }

    {
        ClipFileWriter file;
        UINT64 remaining = fi.file_size;

        clip_ensure_parent_dir(full_path);
        if (!clip_file_writer_open(&file, full_path, fi.file_size)) {
            clip_log(clip, L"CLIP-R: File creation failed (%lu).", GetLastError());
            return FALSE;
        }
        while (remaining > 0) {
            DWORD to_read = remaining > CLIP_FILE_BUFFER_SIZE
                                ? CLIP_FILE_BUFFER_SIZE : (DWORD)remaining;
            if (!clip->sharing_enabled || generation != clip->reader_generation ||
                !clip_recv_exact(s, file.buffer, (int)to_read)) {
                clip_file_writer_abort(&file);
                return FALSE;
            }
            if (!clip_file_writer_write(&file, to_read)) {
                clip_log(clip, L"CLIP-R: File write failed (%lu).", GetLastError());
                clip_file_writer_abort(&file);
                return FALSE;
            }
            remaining -= to_read;
        }
        if (!clip_file_writer_finish(&file)) {
            clip_log(clip, L"CLIP-R: File completion failed (%lu).", GetLastError());
            return FALSE;
        }
    }
    return TRUE;
}
/* ---- Reader channel: request next format or apply ---- */

static void clip_reader_free_pending(VmClipboard clip)
{
    int i;
    for (i = 0; i < clip->reader_fmt_count; i++) {
        if (clip->reader_fmts[i].data) {
            HeapFree(GetProcessHeap(), 0, clip->reader_fmts[i].data);
            clip->reader_fmts[i].data = NULL;
        }
    }
    if (clip->reader_hdrop) {
        GlobalFree(clip->reader_hdrop);
        clip->reader_hdrop = NULL;
    }
    asb_clipboard_temp_discard(clip->temp);
    clip->temp = NULL;
    clip->temp_dir[0] = L'\0';
}

/* Caller holds reader_cs. */
static void clip_reader_free_meta_locked(VmClipboard clip)
{
    if (clip->reader_meta) {
        HeapFree(GetProcessHeap(), 0, clip->reader_meta);
        clip->reader_meta = NULL;
    }
    clip->reader_meta_count = 0;
}

/* A FORMAT_LIST we are not allowed to accept must not leave the previous list's
   accept token live: otherwise a late FILE_LIST from that old list could still
   install metadata after focus/sharing was turned off. */
static void clip_reader_clear_accept_locked(VmClipboard clip)
{
    clip->reader_list_accepted = FALSE;
    clip->reader_expect_meta = FALSE;
    clip->reader_formats_done = FALSE;
    clip->reader_files_requested = FALSE;
}

static int clip_wait_readable(SOCKET s, int timeout_ms)
{
    fd_set rfds;
    struct timeval tv;

    if (s == INVALID_SOCKET) return -1;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return select(0, &rfds, NULL, NULL, &tv);
}

static void clip_reader_post_apply(VmClipboard clip)
{
    if (clip->hwnd && IsWindow(clip->hwnd))
        PostMessageW(clip->hwnd, WM_CLIP_READER_APPLY, 0, 0);
}

/* Ask the guest for the file bytes the old (eager) way.  Used for guests
   that do not support FILE_LIST, or when OLE advertisement failed. */
static void clip_reader_request_files_eager(VmClipboard clip, SOCKET s)
{
    ClipHeader hdr;

    if (!clip->sharing_enabled ||
        clip->reader_generation != clip->sharing_generation) return;
    if (clip->reader_files_requested) return;
    clip->reader_files_requested = TRUE;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FORMAT_DATA_REQ;
    hdr.format = CF_HDROP;
    hdr.data_size = 0;

    EnterCriticalSection(&clip->reader_cs);
    clip_send_all(s, &hdr, sizeof(hdr));
    LeaveCriticalSection(&clip->reader_cs);

    clip_log(clip, L"CLIP-R: Requesting files eagerly.");
}

static void clip_reader_maybe_apply(VmClipboard clip, SOCKET s)
{
    (void)s;

    if (!clip->sharing_enabled ||
        clip->reader_generation != clip->sharing_generation) return;
    if (!clip->reader_formats_done) return;

    if (!clip->reader_has_hdrop) {
        clip->reader_meta_deadline = 0;
        clip_reader_post_apply(clip);
        return;
    }

    if (clip->reader_meta_count > 0) {
        clip->reader_meta_deadline = 0;
        /* Apply on the reader thread so the display thread (and the guest's
           rendered frame) is never blocked waiting for OleSetClipboard, which
           can stall on a slow/hung clipboard viewer. */
        InterlockedExchange(&clip->writer_suppress, 1);
        if (clip->ole_event && clip->ole_done) {
            ResetEvent(clip->ole_done);
            SetEvent(clip->ole_event);
            WaitForSingleObject(clip->ole_done, 30000);
            if (InterlockedCompareExchange(&clip->ole_apply_ok, 0, 0)) {
                DWORD seq = GetClipboardSequenceNumber();
                if (seq != 0) {
                    InterlockedExchange(&clip->pushed_seq, (LONG)seq);
                    InterlockedExchange(&clip->pushed_seq_valid, 1);
                }
            } else {
                clip_log(clip, L"CLIP-R: Lazy file advertise failed; fetching eagerly.");
                InterlockedExchange(&clip->reader_want_eager, 1);
            }
        } else {
            /* No OLE thread (should not happen): fall back to eager. */
            InterlockedExchange(&clip->reader_want_eager, 1);
        }
        return;
    }

    if (!clip->reader_expect_meta) {
        /* Old guest: it sent CF_HDROP as part of the normal fetch, so the
           files are already in the private secure root. */
        if (clip->temp &&
            (!asb_clipboard_temp_prepare(clip->temp) ||
             !(clip->reader_hdrop = clip_file_build_hdrop(clip->temp_dir)))) {
            EnterCriticalSection(&clip->reader_cs);
            clip_reader_free_pending(clip);
            clip->reader_fmt_count = 0;
            LeaveCriticalSection(&clip->reader_cs);
            clip_log(clip, L"CLIP-R: Could not prepare clipboard files.");
            return;
        }
        clip->reader_meta_deadline = 0;
        clip_reader_post_apply(clip);
        return;
    }

    /* New guest promised metadata.  The walk can take a while on big trees,
       so wait; the deadline only covers a guest that dies mid-walk. */
    if (clip->reader_meta_deadline == 0)
        clip->reader_meta_deadline = GetTickCount64() + CLIP_META_WAIT_MS;
}

static void clip_reader_request_next(VmClipboard clip, SOCKET s)
{
    ClipHeader hdr;

    if (!clip->sharing_enabled ||
        clip->reader_generation != clip->sharing_generation) return;

    while (clip->reader_fetch_idx < clip->reader_fmt_count &&
           clip->reader_fmts[clip->reader_fetch_idx].is_hdrop)
        clip->reader_fetch_idx++;

    if (clip->reader_fetch_idx >= clip->reader_fmt_count) {
        clip->reader_formats_done = TRUE;
        clip_reader_maybe_apply(clip, s);
        return;
    }

    /* A guest that answers CF_HDROP with FILE_DATA frames needs the eager-file
       gate open before those frames arrive, not only after the terminating
       empty FORMAT_DATA_RESP.  Lazy lists mark their CF_HDROP entry as
       is_hdrop and are skipped above, so this only applies to old/eager
       guests (and to the explicit OLE fallback request). */
    if (clip->reader_fmts[clip->reader_fetch_idx].remote_id == CF_HDROP)
        clip->reader_files_requested = TRUE;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_FORMAT_DATA_REQ;
    hdr.format = clip->reader_fmts[clip->reader_fetch_idx].remote_id;
    hdr.data_size = 0;

    EnterCriticalSection(&clip->reader_cs);
    clip_send_all(s, &hdr, sizeof(hdr));
    LeaveCriticalSection(&clip->reader_cs);
}

static BOOL clip_reader_handle_message(VmClipboard clip, SOCKET s, const ClipHeader *hdr);

/* Serve one CLIP_MSG_FILE_DATA_REQ from the paste's IStream.  Runs on the
   reader thread and writes into the staging file that stream created, so it
   can drain it (and show progress) concurrently.  Returns FALSE when the
   connection must be torn down (cancel, validation failure, I/O error). */
static BOOL clip_reader_serve_file_request(VmClipboard clip, SOCKET s)
{
    ClipHeader rhdr, r;
    ClipFileInfo fi;
    UINT32 idx;
    LONG sharing_gen;
    LONG list_gen;
    int expect_dir;
    wchar_t expect_name[MAX_PATH];
    UINT64 expect_size;
    BOOL ok = TRUE;
    HANDLE hf = INVALID_HANDLE_VALUE;
    BYTE *chunk = NULL;
    UINT64 unread = 0;
    BOOL discarding = FALSE;
    BOOL drop = FALSE;
    ULONGLONG reply_deadline;

    ZeroMemory(&fi, sizeof(fi));
    ZeroMemory(&r, sizeof(r));

    /* Take the request out of the slot.  Clear pending while still holding the
       lock: a stream can only claim the (still busy) slot after we free it. */
    EnterCriticalSection(&clip->xfer_cs);
    idx         = (UINT32)clip->file_req_idx;
    sharing_gen = clip->xfer_sharing_gen;
    list_gen    = clip->xfer_list_gen;
    expect_size = clip->xfer_total;
    expect_dir  = clip->xfer_is_dir;
    wcscpy_s(expect_name, MAX_PATH, clip->xfer_req_name);
    /* Take ownership of the staging-file handle the stream created for us.
       Opening by path here raced an early IStream::Release, which retired its
       secure root while the reply was already on the wire. */
    hf = clip->xfer_hFile;
    clip->xfer_hFile = INVALID_HANDLE_VALUE;
    drop = clip->xfer_cancel;
    InterlockedExchange(&clip->file_req_pending, 0);
    LeaveCriticalSection(&clip->xfer_cs);

    /* Sharing was disabled, the link was recycled, or the guest list changed
       while this paste waited.  Do not ask for a body under an old list. */
    if (!clip->sharing_enabled || sharing_gen != clip->sharing_generation ||
        list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0)) {
        if (list_gen != InterlockedCompareExchange(&clip->reader_list_gen, 0, 0))
            clip_log(clip, L"CLIP-R: Request %u dropped: guest list changed.", idx);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        EnterCriticalSection(&clip->xfer_cs);
        clip_lazy_release_slot(clip, TRUE);
        LeaveCriticalSection(&clip->xfer_cs);
        SetEvent(clip->xfer_event);
        return FALSE;
    }

    if (drop) {
        /* The paste released its IStream before its request went out.  Do not
           ask the guest for a body (possibly gigabytes) that nobody will read:
           nothing has been sent yet, so the slot can be freed immediately and
           the next queued paste starts without waiting for a drain. */
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        EnterCriticalSection(&clip->xfer_cs);
        clip_lazy_discard_staging(clip);
        clip_lazy_release_slot(clip, FALSE);
        LeaveCriticalSection(&clip->xfer_cs);
        SetEvent(clip->xfer_event);
        clip_log(clip, L"CLIP-R: Request %u dropped before it was sent "
                       L"(paste abandoned).", idx);
        return TRUE;
    }

    reply_deadline = GetTickCount64() + CLIP_REPLY_WAIT_MS;

    rhdr.magic = CLIP_MAGIC;
    rhdr.msg_type = CLIP_MSG_FILE_DATA_REQ;
    rhdr.format = 0;
    rhdr.data_size = 4;

    EnterCriticalSection(&clip->reader_cs);
    if (!clip_send_all(s, &rhdr, sizeof(rhdr)) || !clip_send_all(s, &idx, 4)) {
        clip_log(clip, L"CLIP-R: Request %u: could not send request "
                       L"(guest closed the connection).", idx);
        ok = FALSE;
    }
    LeaveCriticalSection(&clip->reader_cs);

    if (ok) {
        /* The guest may interleave a fresh FORMAT_LIST / FILE_LIST or an eager
           CF_HDROP stream if the user copies again mid-paste; fold those in
           until the reply tagged with our index arrives.  The tag keeps an
           eager file body from being mistaken for the pasted file. */
        for (;;) {
            int wr;

            if (clip->stop || !clip->sharing_enabled ||
                sharing_gen != clip->sharing_generation) { ok = FALSE; break; }
            wr = clip_wait_readable(s, 200);
            if (wr < 0) {
                clip_log(clip, L"CLIP-R: Request %u: connection lost while "
                               L"waiting for the file reply.", idx);
                ok = FALSE;
                break;
            }
            if (wr == 0) {
                /* Bound the wait: a guest that never answers would otherwise
                   block this thread and every paste queued behind it. */
                if (GetTickCount64() >= reply_deadline) {
                    clip_log(clip, L"CLIP-R: Request %u: no file reply after "
                                   L"%lu s; rebuilding the connection.",
                              idx, (unsigned long)(CLIP_REPLY_WAIT_MS / 1000));
                    ok = FALSE;
                    break;
                }
                continue;
            }
            if (!clip_recv_exact(s, &r, sizeof(r)) || r.magic != CLIP_MAGIC) {
                clip_log(clip, L"CLIP-R: Request %u: connection lost while "
                               L"waiting for the file reply.", idx);
                ok = FALSE;
                break;
            }
            if (r.msg_type == CLIP_MSG_FILE_DATA && r.format == idx + 1) {
                clip->xfer_last_rx = GetTickCount64();
                break;
            }
            if (!clip_reader_handle_message(clip, s, &r)) {
                ok = FALSE;
                break;
            }
        }
    }

    if (ok) {
        if (r.data_size < sizeof(fi) || r.data_size > 16384 ||
            !clip_recv_exact(s, &fi, sizeof(fi)))
            ok = FALSE;
        else if (fi.path_len != r.data_size - sizeof(fi) ||
                 fi.path_len >= MAX_PATH * sizeof(wchar_t) ||
                 (fi.path_len % sizeof(wchar_t)) != 0 ||
                 fi.is_directory > 1 || (fi.is_directory && fi.file_size))
            ok = FALSE;
        else
            unread = fi.file_size;
    }

    if (ok) {
        clip_log(clip, L"CLIP-R: Serving request %u ('%ls', %llu bytes).",
                 idx, expect_name, (unsigned long long)expect_size);
        /* The guest serves by index into its newest file snapshot, so after the
           user copies something else an old advertised entry can map to a
           different file.  Verify the name and size and fail the paste rather
           than return the wrong bytes. */
        wchar_t rel[MAX_PATH];
        BOOL named = FALSE;

        rel[0] = L'\0';
        if (fi.path_len > 0) {
            if (clip_recv_exact(s, rel, (int)fi.path_len))
                named = clip_wire_name((const BYTE *)rel, fi.path_len, rel);
            else
                ok = FALSE;
        }

        if (ok && (!named || fi.is_directory != expect_dir ||
                   wcscmp(rel, expect_name) != 0 ||
                   (!fi.is_directory && fi.file_size != expect_size))) {
            clip_log(clip, L"CLIP-R: File reply does not match request %u (want '%ls', "
                           L"%llu bytes; got '%ls', %llu%s); aborting paste.",
                      idx, expect_name, (unsigned long long)expect_size,
                      named ? rel : L"", (unsigned long long)fi.file_size,
                      fi.is_directory ? L", directory" : L"");
            /* The guest has copied something else since this list was
               advertised.  Invalidate every stream from that advertisement so
               a queued paste cannot ask for the old index again, then refresh
               through our own focus-bypass token. */
            InterlockedIncrement(&clip->reader_list_gen);
            clip_lazy_cancel_stale(clip, L"stale guest list");
            InterlockedExchange(&clip->reader_pull_needed, 1);
            ok = FALSE;
        }
    }

    if (ok && !fi.is_directory) {
        /* Released before the first byte arrived: discard the whole body
           instead of writing a file nobody will ever read. */
        EnterCriticalSection(&clip->xfer_cs);
        if (clip->xfer_cancel) discarding = TRUE;
        LeaveCriticalSection(&clip->xfer_cs);

        if (hf == INVALID_HANDLE_VALUE) {
            /* The requesting stream was released before we got here.  It has
               already retired its staging root; the request is dead, but we
               still drain the body to keep the connection usable. */
            clip_log(clip, L"CLIP-R: Request %u has no staging handle "
                           L"(stream released); draining the body.", idx);
            discarding = TRUE;
        }
        {
            if (hf != INVALID_HANDLE_VALUE)
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            chunk = (BYTE *)HeapAlloc(GetProcessHeap(), 0, CLIP_FILE_CHUNK);
            while (ok && unread > 0) {
                DWORD to_read = unread > CLIP_FILE_CHUNK
                                    ? CLIP_FILE_CHUNK : (DWORD)unread;
                DWORD written = 0;
                BOOL cancel_now;
                if (!clip->sharing_enabled || sharing_gen != clip->sharing_generation) {
                    ok = FALSE;
                    break;
                }
                if (!chunk || !clip_recv_exact(s, chunk, (int)to_read)) {
                    clip_log(clip, L"CLIP-R: Request %u body receive failed after "
                                   L"%llu of %llu bytes (error %d, guest cancelled?).",
                              idx, (unsigned long long)(fi.file_size - unread),
                              (unsigned long long)fi.file_size, WSAGetLastError());
                    ok = FALSE;
                    break;
                }
                clip->xfer_last_rx = GetTickCount64();

                /* Read the abandon flag under the slot lock so it can never be
                   confused with a newer transfer's flag. */
                EnterCriticalSection(&clip->xfer_cs);
                cancel_now = clip->xfer_cancel;
                LeaveCriticalSection(&clip->xfer_cs);
                if (cancel_now && !discarding) {
                    discarding = TRUE;
                    clip_log(clip, L"CLIP-R: Request %u abandoned by the paste; "
                                   L"discarding the remaining %llu bytes.",
                              idx, (unsigned long long)unread);
                    if (hf != INVALID_HANDLE_VALUE) {
                        CloseHandle(hf);
                        hf = INVALID_HANDLE_VALUE;
                    }
                }

                if (!discarding) {
                    if (!WriteFile(hf, chunk, to_read, &written, NULL) ||
                        written != to_read) {
                        clip_log(clip, L"CLIP-R: Request %u staging write failed after "
                                       L"%llu of %llu bytes (error %lu).",
                                  idx, (unsigned long long)(fi.file_size - unread),
                                  (unsigned long long)fi.file_size, GetLastError());
                        ok = FALSE;
                        break;
                    }
                }
                unread -= to_read;
                SetEvent(clip->xfer_event);
            }
            if (chunk) HeapFree(GetProcessHeap(), 0, chunk);
            chunk = NULL;
        }
    }

    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        hf = INVALID_HANDLE_VALUE;
    }

    /* A stream that stalled was released with cancel=1; its private root is
       retired, but the collector cannot remove a file whose writer handle was
       still open.  Remove the partially staged body now that this handle is
       closed so no half-copied 20 GB file is left behind. */
    if (!ok || discarding) clip_lazy_discard_staging(clip);

    /* Never drain a rejected body (it can be gigabytes): returning FALSE tears
       the connection down, which also stops the guest from sending it. */
    EnterCriticalSection(&clip->xfer_cs);
    clip_lazy_release_slot(clip, !ok);
    LeaveCriticalSection(&clip->xfer_cs);
    SetEvent(clip->xfer_event);
    return ok;
}

static BOOL clip_reader_handle_message(VmClipboard clip, SOCKET s, const ClipHeader *hdr)
{
    LONG generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);

    /* Sharing off is a hard gate on all guest->host traffic.  A generation
       change invalidates the last accepted list, but a fresh FORMAT_LIST must
       still be parsed so reader_generation can catch up.  FILE_DATA declares
       only its metadata, so an unsolicited body cannot be drained safely:
       dropping the link is the only safe rejection for that message type. */
    if (!clip->sharing_enabled ||
        (generation != clip->reader_generation &&
         hdr->msg_type != CLIP_MSG_FORMAT_LIST)) {
        if (hdr->msg_type == CLIP_MSG_FILE_DATA) return FALSE;
        EnterCriticalSection(&clip->reader_cs);
        clip_reader_clear_accept_locked(clip);
        LeaveCriticalSection(&clip->reader_cs);
        return clip_drain_payload(s, hdr->data_size);
    }

    switch (hdr->msg_type) {

    case CLIP_MSG_FORMAT_LIST: {
        BYTE *buf;
        UINT32 count, i, effective_size = hdr->data_size;
        int off;
        BOOL valid = TRUE;
        BOOL lazy = FALSE;
        BOOL pulled = FALSE;

        if (effective_size < 4 || effective_size > 16384) return FALSE;
        buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, hdr->data_size);
        if (!buf) return FALSE;
        if (!clip_recv_exact(s, buf, (int)hdr->data_size)) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }

        /* The lazy marker is accepted only as exactly four trailing bytes
           after exactly `count` parsed entries.  Treat its presence as a
           shorter parse window so any extra bytes make the parse fail. */
        if (hdr->data_size >= 8 &&
            *(UINT32 *)(buf + hdr->data_size - 4) == CLIP_LAZY_MARKER) {
            lazy = TRUE;
            effective_size = hdr->data_size - 4;
        }
        if (effective_size < 4) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }

        /* A PULL_LIST token is a focus bypass only.  It never bypasses the
           sharing gate above, and it is valid only in the generation that
           issued it (10-second expiry is set by clip_reader_request_list). */
        if (InterlockedCompareExchange(&clip->reader_pull_sent, 0, 0)) {
            if (generation == clip->reader_pull_generation &&
                GetTickCount64() < clip->reader_pull_deadline)
                pulled = TRUE;
            else {
                InterlockedExchange(&clip->reader_pull_sent, 0);
                clip->reader_pull_deadline = 0;
            }
        }
        if (pulled) {
            InterlockedExchange(&clip->reader_suppress, 0);
            clip_log(clip, L"CLIP-R: Accepting the requested clipboard list.");
        }

        if (!pulled && InterlockedExchange(&clip->reader_suppress, 0)) {
            clip_log(clip, L"CLIP-R: FORMAT_LIST suppressed (echo from host->guest).");
            EnterCriticalSection(&clip->reader_cs);
            clip_reader_clear_accept_locked(clip);
            LeaveCriticalSection(&clip->reader_cs);
            HeapFree(GetProcessHeap(), 0, buf);
            return TRUE;
        }
        if (!pulled && !clip->sync_enabled) {
            clip_log(clip, L"CLIP-R: FORMAT_LIST discarded (sync disabled).");
            EnterCriticalSection(&clip->reader_cs);
            clip_reader_clear_accept_locked(clip);
            LeaveCriticalSection(&clip->reader_cs);
            HeapFree(GetProcessHeap(), 0, buf);
            return TRUE;
        }

        count = *(UINT32 *)buf;
        if (count > CLIP_MAX_FORMATS || count > (effective_size - 4) / 8) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }
        off = 4;

        EnterCriticalSection(&clip->reader_cs);
        clip_reader_free_pending(clip);
        clip_reader_free_meta_locked(clip);
        clip->reader_fmt_count = 0;
        clip->reader_has_hdrop = FALSE;
        clip->reader_list_accepted = FALSE;
        for (i = 0; i < count && off + 8 <= (int)effective_size; i++) {
            UINT32 fmt_id   = *(UINT32 *)(buf + off); off += 4;
            UINT32 name_len = *(UINT32 *)(buf + off); off += 4;
            UINT local_id = fmt_id;

            if (!fmt_id || fmt_id > 0xFFFF || name_len >= 256 ||
                name_len > effective_size - (UINT32)off ||
                (name_len && (fmt_id < 0xC000 || memchr(buf + off, 0, name_len)))) {
                valid = FALSE;
                break;
            }
            if (name_len) {
                char name[256];
                memcpy(name, buf + off, name_len);
                name[name_len] = '\0';
                local_id = RegisterClipboardFormatA(name);
                if (!local_id) { valid = FALSE; break; }
            }
            off += (int)name_len;

            if (clip_should_skip(fmt_id) ||
                (fmt_id >= CF_GDIOBJFIRST && fmt_id <= CF_GDIOBJLAST))
                continue;

            clip->reader_fmts[clip->reader_fmt_count].local_id = local_id;
            clip->reader_fmts[clip->reader_fmt_count].remote_id = fmt_id;
            clip->reader_fmts[clip->reader_fmt_count].data = NULL;
            clip->reader_fmts[clip->reader_fmt_count].data_size = 0;
            clip->reader_fmts[clip->reader_fmt_count].is_hdrop =
                (lazy && local_id == CF_HDROP);
            if (local_id == CF_HDROP) clip->reader_has_hdrop = TRUE;
            clip->reader_fmt_count++;
        }
        if (i != count || off != (int)effective_size) valid = FALSE;
        if (valid) {
            clip->reader_fetch_idx   = 0;
            clip->reader_expect_meta = lazy;
            clip->reader_files_requested = FALSE;
            clip->reader_formats_done = FALSE;
            clip->reader_meta_deadline = 0;
            clip->reader_generation = generation;
            clip->reader_list_accepted = TRUE;
            /* Invalidate IStreams built from the previous advertisement even
               when sharing_generation did not change (the guest copied again). */
            InterlockedIncrement(&clip->reader_list_gen);
            /* Remember that this epoch answered a paste-time pull.  Objects
               built from it must not pull again while the same paste is live. */
            if (pulled)
                InterlockedExchange(&clip->reader_last_pulled_list_gen,
                                    InterlockedCompareExchange(&clip->reader_list_gen, 0, 0));
            InterlockedExchange(&clip->reader_want_eager, 0);
        }
        LeaveCriticalSection(&clip->reader_cs);

        HeapFree(GetProcessHeap(), 0, buf);
        if (!valid || !clip->sharing_enabled ||
            generation != clip->sharing_generation)
            return !valid ? FALSE : TRUE;

        clip_lazy_cancel_stale(clip, L"new guest list");

        /* v0.1.14 staging lifecycle: the old eager root must not survive a
           new list.  Lazy paste roots are private to their IStream. */
        clip_eager_temp_reset(clip);

        clip_log(clip, L"CLIP-R: Received format list (%d formats)%s, fetching data...",
                 clip->reader_fmt_count,
                 clip->reader_expect_meta ? L" [lazy files]" : L"");
        clip_reader_request_next(clip, s);
        return TRUE;
    }

    case CLIP_MSG_FORMAT_DATA_RESP: {
        int idx;
        UINT remote;
        BOOL is_hdrop;
        BYTE *data = NULL;

        if (!clip->sharing_enabled || generation != clip->sharing_generation)
            return FALSE;
        EnterCriticalSection(&clip->reader_cs);
        idx = clip->reader_fetch_idx;
        if (idx < 0 || idx >= clip->reader_fmt_count) {
            BOOL eager_done = (hdr->format == CF_HDROP && hdr->data_size == 0 &&
                               clip->reader_files_requested);
            LeaveCriticalSection(&clip->reader_cs);
            /* Old eager guest: the FILE_DATA frames have been staged and this
               empty CF_HDROP response closes the fallback request. */
            if (eager_done) {
                if (clip->temp &&
                    (!asb_clipboard_temp_prepare(clip->temp) ||
                     !(clip->reader_hdrop = clip_file_build_hdrop(clip->temp_dir)))) {
                    EnterCriticalSection(&clip->reader_cs);
                    clip_reader_free_pending(clip);
                    clip->reader_fmt_count = 0;
                    LeaveCriticalSection(&clip->reader_cs);
                    clip_log(clip, L"CLIP-R: Could not prepare eager clipboard files.");
                    return FALSE;
                }
                clip_reader_post_apply(clip);
                return TRUE;
            }
            return FALSE;
        }
        remote = clip->reader_fmts[idx].remote_id;
        is_hdrop = clip->reader_fmts[idx].is_hdrop;
        LeaveCriticalSection(&clip->reader_cs);

        if (hdr->format != remote || hdr->data_size > CLIP_MAX_PAYLOAD ||
            (remote == CF_HDROP && hdr->data_size != 0))
            return FALSE;

        if (hdr->data_size > 0) {
            data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, hdr->data_size);
            if (!data || !clip_recv_exact(s, data, (int)hdr->data_size)) {
                if (data) HeapFree(GetProcessHeap(), 0, data);
                return FALSE;
            }
        }
        if (!clip->sharing_enabled || generation != clip->sharing_generation) {
            if (data) HeapFree(GetProcessHeap(), 0, data);
            return FALSE;
        }

        EnterCriticalSection(&clip->reader_cs);
        /* An old eager guest sends CF_HDROP as an empty response followed by
           FILE_DATA frames; mark it now so the apply path can publish the
           staged root.  Lazy lists already marked it at FORMAT_LIST time. */
        if (is_hdrop || remote == CF_HDROP)
            clip->reader_fmts[idx].is_hdrop = TRUE;
        if (data) {
            clip->reader_fmts[idx].data = data;
            clip->reader_fmts[idx].data_size = hdr->data_size;
        }
        clip->reader_fetch_idx++;
        LeaveCriticalSection(&clip->reader_cs);

        clip_reader_request_next(clip, s);
        return TRUE;
    }

    case CLIP_MSG_FILE_LIST: {
        BYTE *buf;
        UINT32 count, i;
        int off;
        BOOL valid = TRUE;
        ClipMeta *meta = NULL;
        int meta_count = 0;

        /* Only metadata for the list we actually accepted may be installed. */
        if (!clip->reader_list_accepted || !clip->reader_expect_meta ||
            !clip->sharing_enabled || generation != clip->sharing_generation)
            return clip_drain_payload(s, hdr->data_size);

        if (hdr->data_size < 4 || hdr->data_size > 1024 * 1024) return FALSE;
        buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, hdr->data_size);
        if (!buf) return FALSE;
        if (!clip_recv_exact(s, buf, (int)hdr->data_size)) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }

        count = *(UINT32 *)buf;
        if (count > CLIP_MAX_META ||
            count > (hdr->data_size - 4) / (4 + 8 + 4 + 1)) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }
        if (count) {
            meta = (ClipMeta *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                         sizeof(ClipMeta) * (size_t)count);
            if (!meta) { HeapFree(GetProcessHeap(), 0, buf); return FALSE; }
        }
        off = 4;
        for (i = 0; i < count; i++) {
            UINT32 name_len;
            UINT64 size;
            UINT32 attrs;
            BYTE dir_flag;
            int is_dir;

            if (off + 4 > (int)hdr->data_size) { valid = FALSE; break; }
            name_len = *(UINT32 *)(buf + off); off += 4;
            if ((int)name_len + 8 + 4 + 1 > (int)hdr->data_size - off ||
                !clip_wire_name(buf + off, name_len, meta[meta_count].name)) {
                valid = FALSE;
                break;
            }
            off += (int)name_len;
            memcpy(&size, buf + off, 8); off += 8;
            memcpy(&attrs, buf + off, 4); off += 4;
            dir_flag = buf[off++];
            if (dir_flag > 1 || (dir_flag && size)) { valid = FALSE; break; }
            is_dir = dir_flag;

            meta[meta_count].size   = size;
            meta[meta_count].attrs  = attrs;
            meta[meta_count].is_dir = is_dir;
            meta_count++;
        }
        if (i != count || off != (int)hdr->data_size) valid = FALSE;
        HeapFree(GetProcessHeap(), 0, buf);

        if (!valid || !clip->sharing_enabled ||
            generation != clip->sharing_generation) {
            if (meta) HeapFree(GetProcessHeap(), 0, meta);
            return FALSE;
        }

        EnterCriticalSection(&clip->reader_cs);
        clip_reader_free_meta_locked(clip);
        if (meta_count > 0) {
            clip->reader_meta = meta;
            clip->reader_meta_count = meta_count;
            meta = NULL;
        }
        clip->reader_meta_deadline = 0;
        InterlockedIncrement(&clip->reader_meta_gen);
        LeaveCriticalSection(&clip->reader_cs);
        if (meta) HeapFree(GetProcessHeap(), 0, meta);

        clip_log(clip, L"CLIP-R: Received file metadata (%d entries).", meta_count);
        if (!clip->reader_files_requested) clip_reader_maybe_apply(clip, s);
        return TRUE;
    }

    case CLIP_MSG_FILE_DATA:
        /* On-demand replies are tagged with idx+1 and consumed by
           clip_reader_serve_file_request; untagged bodies are the old eager
           CF_HDROP stream.  Never treat a tagged reply as eager files. */
        if (hdr->format != 0 || !clip->reader_files_requested ||
            !clip->reader_has_hdrop)
            return FALSE;
        return clip_reader_recv_file_data(clip, s, hdr);

    default:
        return clip_drain_payload(s, hdr->data_size);
    }
}
/* ---- Reader recv thread ---- */

/* Announce host support for the guest->host lazy file protocol.  The reader
   socket is fresh here; an old guest will log the unknown message, drain the
   payload and carry on.  Send before any FORMAT_LIST can be received so a new
   guest never has to guess whether the marker is legal. */
static BOOL clip_send_host_capability(VmClipboard clip, SOCKET s,
                                      const wchar_t *tag)
{
    ClipHeader hdr;
    UINT32 caps = CLIP_HOST_CAP_LAZY_FILES;

    if (s == INVALID_SOCKET) return FALSE;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_HOST_CAPABILITY;
    hdr.format = 0;
    hdr.data_size = sizeof(caps);

    if (!clip_send_all(s, &hdr, sizeof(hdr)) ||
        !clip_send_all(s, &caps, sizeof(caps))) {
        clip_log(clip, L"%ls Failed to send host capabilities.", tag);
        return FALSE;
    }

    clip_log(clip, L"%ls Sent host capabilities (lazy files).", tag);
    return TRUE;
}

/* Ask the guest to send its current clipboard list.  Used after a stale
   request was refused: the host's advertisement no longer matches the guest,
   and the guest will not send a new list on its own while sync is off.  An
   old guest logs "Unknown msg_type 7" and skips the frame, so the connection
   stays usable. */
static void clip_reader_request_list(VmClipboard clip, SOCKET s)
{
    ClipHeader hdr;

    /* The token only relaxes focus/sync gating.  It must never make a disabled
       clipboard accept guest data, and it belongs to exactly one generation. */
    if (!clip->sharing_enabled || s == INVALID_SOCKET) return;

    hdr.magic = CLIP_MAGIC;
    hdr.msg_type = CLIP_MSG_PULL_LIST;
    hdr.format = 0;
    hdr.data_size = 0;

    clip->reader_pull_generation =
        (LONG)InterlockedCompareExchange(&clip->sharing_generation, 0, 0);
    InterlockedExchange(&clip->reader_pull_sent, 1);
    clip->reader_pull_deadline = GetTickCount64() + CLIP_PULL_WAIT_MS;
    EnterCriticalSection(&clip->reader_cs);
    clip_send_all(s, &hdr, sizeof(hdr));
    LeaveCriticalSection(&clip->reader_cs);
    clip_log(clip, L"CLIP-R: Asked the guest to re-send its clipboard list "
                   L"(stale advertisement).");
}

static DWORD WINAPI clip_reader_thread_proc(LPVOID param)
{
    VmClipboard clip = (VmClipboard)param;
    SOCKET s;
    ClipHeader hdr;

    while (!clip->stop) {
        while (!clip->stop) {
            int wait;
            SOCKET rs;

            if (clip->reader_socket != INVALID_SOCKET) break;

            { GUID svc; hcs_service_guid(clip->os_type, 6, &svc);
              rs = clip_connect_hv(&clip->runtime_id, &svc, 2000); }
            if (rs != INVALID_SOCKET) {
                UINT32 ready_magic = 0;
                if (clip_recv_exact(rs, &ready_magic, sizeof(ready_magic)) &&
                    ready_magic == CLIP_READY_MAGIC) {
                    DWORD no_timeout = 0;
                    setsockopt(rs, SOL_SOCKET, SO_RCVTIMEO, (char *)&no_timeout, sizeof(no_timeout));
                    if (!clip_send_host_capability(clip, rs, L"CLIP-R:")) {
                        closesocket(rs);
                        for (wait = 0; wait < 3000 && !clip->stop; wait += 500)
                            Sleep(500);
                        continue;
                    }
                    clip->reader_socket = rs;
                    InterlockedExchange(&clip->reader_link_up, 1);
                    /* A new guest->host link invalidates deferred metadata from
                       the OLD guest, but must NOT bump sharing_generation: that
                       is the global gate for host->guest transfers too, and it
                       would make the pushed file snapshot stale mid-paste. */
                    EnterCriticalSection(&clip->reader_cs);
                    clip->reader_generation = -1;
                    clip_reader_clear_accept_locked(clip);
                    clip_reader_free_meta_locked(clip);
                    LeaveCriticalSection(&clip->reader_cs);
                    clip_log(clip, L"CLIP-R: Connected (GUID :0006).");
                    break;
                }
                closesocket(rs);
            }

            for (wait = 0; wait < 3000 && !clip->stop; wait += 500)
                Sleep(500);
        }

        if (clip->stop) break;

        s = clip->reader_socket;

        while (!clip->stop) {
            int r;

            /* A stale advertisement was detected (or the guest copied again
               while we were unfocused): refresh before serving any queued
               paste, otherwise an old IStream could ask for the old index and
               receive the new file's bytes. */
            if (InterlockedExchange(&clip->reader_pull_needed, 0))
                clip_reader_request_list(clip, s);

            /* An IStream on the paste side asked for one file: serve it before
               touching the socket for anything else. */
            if (InterlockedCompareExchange(&clip->file_req_pending, 1, 1)) {
                if (!clip_reader_serve_file_request(clip, s)) break;
                continue;
            }

            /* The OLE advertisement failed; the apply handler asked for the
               files to be fetched the eager way instead. */
            if (InterlockedCompareExchange(&clip->reader_want_eager, 0, 1)) {
                if (!clip->reader_files_requested)
                    clip_reader_request_files_eager(clip, s);
            }

            /* Guest promised FILE_LIST but never sent it (crashed mid-walk).  Do
               NOT fall back to an eager 10 GB transfer: that is what froze the
               guest.  Apply whatever non-file formats we have (if any) and drop
               the file list; a retry will re-send it. */
            if (clip->reader_meta_deadline != 0 &&
                GetTickCount64() >= clip->reader_meta_deadline) {
                clip->reader_meta_deadline = 0;
                clip->reader_expect_meta = FALSE;
                clip_log(clip, L"CLIP-R: Timed out waiting for file metadata; "
                               L"not fetching eagerly (lazy promise dropped).");
                clip_reader_post_apply(clip);
            }

            r = clip_wait_readable(s, 50);
            if (r < 0) break;
            if (r == 0) continue;

            if (!clip_recv_exact(s, &hdr, sizeof(hdr))) break;
            if (hdr.magic != CLIP_MAGIC) break;
            if (!clip_reader_handle_message(clip, s, &hdr)) break;
        }

        InterlockedExchange(&clip->reader_link_up, 0);
        InterlockedExchange(&clip->reader_pull_sent, 0);
        clip->reader_pull_deadline = 0;
        clip_reader_free_pending(clip);
        /* The reader thread is gone (or about to reconnect): no one can serve
           an outstanding request.  Close the duplicated staging handle and
           fail the active transfer so its IStream::Read returns immediately
           instead of waiting for the 120 s slot deadline.  Streams queued
           behind it can then claim the slot again after the reconnect. */
        EnterCriticalSection(&clip->xfer_cs);
        if (clip->xfer_hFile && clip->xfer_hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(clip->xfer_hFile);
            clip->xfer_hFile = INVALID_HANDLE_VALUE;
        }
        clip_lazy_discard_staging(clip);
        if (clip->xfer_active) {
            clip_log(clip, L"CLIP-R: Reader went away during a file transfer; "
                           L"failing it.");
            clip->xfer_error  = TRUE;
            clip->xfer_done   = TRUE;
            clip->xfer_active = FALSE;
            InterlockedExchange(&clip->file_req_pending, 0);
            SetEvent(clip->xfer_event);
        }
        LeaveCriticalSection(&clip->xfer_cs);
        /* Atomically claim the socket so the reader thread and clip_stop()
           never double-close the same handle (App Verifier invalid-handle). */
        {
            SOCKET old = (SOCKET)InterlockedExchangePointer(
                (PVOID volatile *)&clip->reader_socket, (PVOID)INVALID_SOCKET);
            if (old != INVALID_SOCKET) closesocket(old);
        }

        if (clip->stop) break;
    }

    clip->reader_thread = NULL;
    return 0;
}

/* ---- Public API ---- */

ASB_API VmClipboard vm_clipboard_create(const GUID *runtime_id,
                                        const wchar_t *os_type,
                                        HWND hwnd,
                                        VmClipboardLogFn log_fn, void *log_ud)
{
    VmClipboard clip;
    wchar_t tmp[MAX_PATH];
    SOCKET writer_s;
    GUID svc;

    clip = (VmClipboard)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*clip));
    if (!clip) return NULL;

    clip_init_ole_formats();

    clip->runtime_id = *runtime_id;
    if (os_type) wcscpy_s(clip->os_type, 32, os_type);
    clip->hwnd = hwnd;
    clip->log_fn = log_fn;
    clip->log_ud = log_ud;
    clip->stop = FALSE;
    clip->sync_enabled = FALSE;
    clip->sharing_enabled = TRUE;
    clip->writer_socket = INVALID_SOCKET;
    clip->reader_socket = INVALID_SOCKET;
    clip->writer_suppress = 0;
    clip->reader_suppress = 0;
    clip->pending_sync = -1;
    clip->pending_push = 0;
    clip->pushed_seq = 0;
    clip->pushed_seq_valid = 0;
    clip->pushed_path_count = 0;
    clip->xfer_hFile = INVALID_HANDLE_VALUE;
    clip->reader_list_gen = 0;
    clip->xfer_list_gen = 0;
    clip->reader_pull_needed = 0;
    clip->reader_pull_sent = 0;
    clip->reader_pull_deadline = 0;
    clip->reader_no_pull_on_paste = 0;
    clip->reader_meta_gen = 0;
    clip->reader_paste_serial = 0;
    clip->reader_paste_streams = 0;
    clip->reader_last_pulled_list_gen = -1;
    clip->reader_refresh_active = 0;
    clip->reader_refresh_cycle = 0;
    clip->reader_refresh_thread = 0;

    InitializeCriticalSection(&clip->writer_cs);
    InitializeCriticalSection(&clip->reader_cs);
    InitializeCriticalSection(&clip->pushed_paths_cs);
    InitializeCriticalSection(&clip->xfer_cs);
    InitializeCriticalSection(&clip->reader_refresh_cs);

    clip->push_event    = CreateEventW(NULL, FALSE, FALSE, NULL);
    clip->xfer_event    = CreateEventW(NULL, FALSE, FALSE, NULL);
    clip->ole_event     = CreateEventW(NULL, FALSE, FALSE, NULL);
    clip->ole_done      = CreateEventW(NULL, FALSE, FALSE, NULL);
    clip->ole_ready_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
    clip->reader_refresh_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* v0.1.14 secure staging lifecycle: a parent in %TEMP%, with each clipboard
       generation getting its own access-controlled root.  No fixed globally
       named directory is created or recursively deleted for live data. */
    {
        DWORD temp_length = GetTempPathW(MAX_PATH, tmp);
        if (!temp_length || temp_length >= MAX_PATH) {
            vm_clipboard_destroy(clip);
            return NULL;
        }
        wcscpy_s(clip->temp_parent, MAX_PATH, tmp);
        asb_clipboard_temp_collect(clip->temp_parent);
    }

    /* Initial writer connection */
    hcs_service_guid(clip->os_type, 5, &svc);
    writer_s = clip_connect_hv(runtime_id, &svc, 2000);
    if (writer_s != INVALID_SOCKET) {
        UINT32 ready_magic = 0;
        if (clip_recv_exact(writer_s, &ready_magic, sizeof(ready_magic)) &&
            ready_magic == CLIP_READY_MAGIC) {
            DWORD no_timeout = 0;
            setsockopt(writer_s, SOL_SOCKET, SO_RCVTIMEO, (char *)&no_timeout, sizeof(no_timeout));
            clip->writer_socket = writer_s;
        } else {
            closesocket(writer_s);
        }
    }

    clip->push_thread   = CreateThread(NULL, 0, clip_push_thread_proc, clip, 0, NULL);
    clip->writer_thread = CreateThread(NULL, 0, clip_writer_thread_proc, clip, 0, NULL);
    clip->ole_thread    = CreateThread(NULL, 0, clip_ole_thread_proc, clip, 0, NULL);
    clip->reader_thread = CreateThread(NULL, 0, clip_reader_thread_proc, clip, 0, NULL);

    /* Sync starts out disabled - tell the guest. */
    clip_queue_sync_enable(clip, FALSE);

    return clip;
}

ASB_API void vm_clipboard_destroy(VmClipboard clip)
{
    if (!clip) return;

    clip->stop = TRUE;

    /* Atomically claim each socket so only one side ever closes it; the writer/
       reader threads close their own via the same exchange (no double-close). */
    {
        SOCKET old = (SOCKET)InterlockedExchangePointer(
            (PVOID volatile *)&clip->writer_socket, (PVOID)INVALID_SOCKET);
        if (old != INVALID_SOCKET) closesocket(old);
    }
    {
        SOCKET old = (SOCKET)InterlockedExchangePointer(
            (PVOID volatile *)&clip->reader_socket, (PVOID)INVALID_SOCKET);
        if (old != INVALID_SOCKET) closesocket(old);
    }

    if (clip->writer_thread) {
        WaitForSingleObject(clip->writer_thread, 3000);
        CloseHandle(clip->writer_thread);
    }
    if (clip->reader_thread) {
        WaitForSingleObject(clip->reader_thread, 3000);
        CloseHandle(clip->reader_thread);
    }

    /* The OLE data object lives on its own STA thread; stop it only after the
       reader thread (which serves its file requests) is gone. */
    InterlockedExchange(&clip->ole_stop, 1);
    if (clip->ole_event) SetEvent(clip->ole_event);
    if (clip->ole_thread) {
        WaitForSingleObject(clip->ole_thread, 5000);
        CloseHandle(clip->ole_thread);
        clip->ole_thread = NULL;
    }
    /* The push worker waits on writer_cs while the writer thread streams a
       file, so it is joined after the writer thread has released the lock. */
    if (clip->push_event) SetEvent(clip->push_event);
    if (clip->push_thread) {
        WaitForSingleObject(clip->push_thread, 3000);
        CloseHandle(clip->push_thread);
    }
    if (clip->push_event) {
        CloseHandle(clip->push_event);
        clip->push_event = NULL;
    }
    if (clip->xfer_event) { CloseHandle(clip->xfer_event); clip->xfer_event = NULL; }
    if (clip->ole_event)  { CloseHandle(clip->ole_event);  clip->ole_event  = NULL; }
    if (clip->ole_done)   { CloseHandle(clip->ole_done);   clip->ole_done   = NULL; }
    if (clip->ole_ready_evt) { CloseHandle(clip->ole_ready_evt); clip->ole_ready_evt = NULL; }
    if (clip->reader_refresh_event) {
        CloseHandle(clip->reader_refresh_event);
        clip->reader_refresh_event = NULL;
    }

    clip_reader_free_pending(clip);
    clip_reader_free_meta_locked(clip);
    if (clip->xfer_hFile && clip->xfer_hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(clip->xfer_hFile);
        clip->xfer_hFile = INVALID_HANDLE_VALUE;
    }
    if (clip->file_snap) {
        HeapFree(GetProcessHeap(), 0, clip->file_snap);
        clip->file_snap = NULL;
        clip->file_snap_count = 0;
    }
    /* Retire every lazy staging root, even if the shell never released its
       IStream.  The helper's lease protocol is the only safe owner here. */
    {
        ClipFCS *s, *streams;
        EnterCriticalSection(&clip->xfer_cs);
        streams = clip->lazy_streams;
        clip->lazy_streams = NULL;
        for (s = streams; s; s = s->next) {
            if (s->hFile && s->hFile != INVALID_HANDLE_VALUE) {
                CloseHandle(s->hFile);
                s->hFile = INVALID_HANDLE_VALUE;
            }
        }
        LeaveCriticalSection(&clip->xfer_cs);
        for (s = streams; s;) {
            ClipFCS *next = s->next;
            asb_clipboard_temp_discard(s->temp);
            s->temp = NULL;
            s = next;
        }
    }
    asb_clipboard_temp_retire_owner(clip);
    asb_clipboard_temp_collect(clip->temp_parent);

    DeleteCriticalSection(&clip->writer_cs);
    DeleteCriticalSection(&clip->reader_cs);
    DeleteCriticalSection(&clip->pushed_paths_cs);
    DeleteCriticalSection(&clip->xfer_cs);
    DeleteCriticalSection(&clip->reader_refresh_cs);

    HeapFree(GetProcessHeap(), 0, clip);
}

ASB_API void vm_clipboard_set_sharing_enabled(VmClipboard clip, BOOL enabled)
{
    if (!clip) return;
    if (InterlockedExchange(&clip->sharing_enabled, enabled != FALSE) ==
        (enabled != FALSE))
        return;

    /* Roll the generation so every deferred lazy list/stream and every cached
       host snapshot from the old sharing state becomes unusable. */
    InterlockedIncrement(&clip->sharing_generation);
    InterlockedExchange(&clip->pushed_seq_valid, 0);
    InterlockedExchange(&clip->pushed_seq, 0);
    clip_log(clip, L"CLIP: Clipboard sharing %s.",
             enabled ? L"ENABLED" : L"DISABLED");

    if (enabled && clip->sync_enabled) {
        clip_queue_sync_enable(clip, TRUE);
        clip_queue_push(clip);
    } else {
        clip_queue_sync_enable(clip, FALSE);
    }
}

ASB_API void vm_clipboard_set_sync_enabled(VmClipboard clip, BOOL enabled)
{
    if (!clip) return;
    if ((BOOL)clip->sync_enabled == enabled) return;

    clip->sync_enabled = enabled;
    clip_log(clip, L"CLIP: Window %s ??? clipboard sync %s.",
             enabled ? L"focused" : L"unfocused",
             enabled ? L"ON" : L"OFF");

    /* Queue rather than send: the UI thread must not block on the clipboard
       socket, which is held for the whole of a file transfer. SYNC_ENABLE is
       queued before the format list so the guest sees them in that order. */
    clip_queue_sync_enable(clip, enabled);

    if (enabled) {
        clip_queue_push(clip);
    }
}

ASB_API void vm_clipboard_on_clipboard_update(VmClipboard clip)
{
    if (!clip) return;
    asb_clipboard_temp_changed((uint64_t)(UINT_PTR)GetClipboardOwner());

    /* Echo suppression */
    if (InterlockedExchange(&clip->writer_suppress, 0)) {
        clip_log(clip, L"CLIP: WM_CLIPBOARDUPDATE suppressed (echo).");
        return;
    }

    /* Focus gate */
    if (!clip->sync_enabled) return;

    clip_queue_push(clip);
}

ASB_API void vm_clipboard_on_reader_apply(VmClipboard clip)
{
    int i;
    BOOL lazy;
    LONG generation;

    if (!clip) return;
    generation = InterlockedCompareExchange(&clip->sharing_generation, 0, 0);
    if (!clip->sharing_enabled || generation != clip->reader_generation) return;

    EnterCriticalSection(&clip->reader_cs);
    if (clip->reader_fmt_count == 0) {
        LeaveCriticalSection(&clip->reader_cs);
        return;
    }
    lazy = (clip->reader_meta_count > 0 &&
            clip->reader_expect_meta &&
            !clip->reader_files_requested &&
            !InterlockedCompareExchange(&clip->reader_want_eager, 0, 0));
    LeaveCriticalSection(&clip->reader_cs);

    /* Guest->host files, lazy path: publish an OLE data object that streams
       each file from the guest only when an application pastes it.  The
       object must be set on an STA, which is the dedicated OLE thread. */
    if (lazy) {
        if (clip->ole_event && clip->ole_done) {
            /* Auto-reset; drop any stale signal from a previous timed-out
               request so this wait cannot return before the work is done. */
            ResetEvent(clip->ole_done);
            SetEvent(clip->ole_event);
            WaitForSingleObject(clip->ole_done, 30000);
            if (InterlockedCompareExchange(&clip->ole_apply_ok, 0, 0)) {
                DWORD seq = GetClipboardSequenceNumber();
                if (seq != 0) {
                    InterlockedExchange(&clip->pushed_seq, (LONG)seq);
                    InterlockedExchange(&clip->pushed_seq_valid, 1);
                }
            } else {
                clip_log(clip, L"CLIP-R: Lazy file advertise failed; fetching eagerly.");
                InterlockedExchange(&clip->reader_want_eager, 1);
            }
            return;
        }
        /* No OLE thread (should not happen): fall through to eager. */
        InterlockedExchange(&clip->reader_want_eager, 1);
        return;
    }

    EnterCriticalSection(&clip->reader_cs);
    if (clip->reader_fmt_count == 0) {
        LeaveCriticalSection(&clip->reader_cs);
        return;
    }

    InterlockedExchange(&clip->writer_suppress, 1);

    if (!OpenClipboard(clip->hwnd)) {
        InterlockedExchange(&clip->writer_suppress, 0);
        clip_reader_free_pending(clip);
        LeaveCriticalSection(&clip->reader_cs);
        return;
    }

    if (!clip->sharing_enabled || generation != clip->sharing_generation) {
        CloseClipboard();
        InterlockedExchange(&clip->writer_suppress, 0);
        clip_reader_free_pending(clip);
        LeaveCriticalSection(&clip->reader_cs);
        return;
    }

    EmptyClipboard();

    {
        BOOL files_published = FALSE;
        DWORD sequence;
        uint64_t owner;

        for (i = 0; i < clip->reader_fmt_count; i++) {
            if (clip->reader_fmts[i].is_hdrop) {
                if (clip->reader_hdrop &&
                    SetClipboardData(clip->reader_fmts[i].local_id,
                                     clip->reader_hdrop)) {
                    clip->reader_hdrop = NULL;   /* clipboard owns it now */
                    files_published = TRUE;
                }
            } else if (clip->reader_fmts[i].data && clip->reader_fmts[i].data_size > 0) {
                HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, clip->reader_fmts[i].data_size);
                if (hMem) {
                    void *ptr = GlobalLock(hMem);
                    if (ptr) {
                        memcpy(ptr, clip->reader_fmts[i].data, clip->reader_fmts[i].data_size);
                        GlobalUnlock(hMem);
                        SetClipboardData(clip->reader_fmts[i].local_id, hMem);
                    } else {
                        GlobalFree(hMem);
                    }
                }
            }
        }

        /* The host clipboard now holds the guest's own content, and the guest
           already has it. Read the sequence number while the clipboard is still
           ours so no other app can have replaced it in between. */
        sequence = GetClipboardSequenceNumber();
        owner = (uint64_t)(UINT_PTR)GetClipboardOwner();
        asb_clipboard_temp_retire_owner(clip);
        asb_clipboard_temp_changed(owner);
        if (files_published)
            asb_clipboard_temp_publish(clip->temp, clip, owner);
        else
            asb_clipboard_temp_discard(clip->temp);
        clip->temp = NULL;
        clip->temp_dir[0] = L'\0';

        if (sequence != 0) {
            InterlockedExchange(&clip->pushed_seq, (LONG)sequence);
            InterlockedExchange(&clip->pushed_seq_valid, 1);
        }
    }

    CloseClipboard();
    InterlockedExchange(&clip->writer_suppress, 0);

    clip_log(clip, L"CLIP-R: Applied %d formats to host clipboard.", clip->reader_fmt_count);
    clip_reader_free_pending(clip);
    LeaveCriticalSection(&clip->reader_cs);
}
