/* Clean-room kernel32.dll-compatible PE32+ DLL for RustNT / COSM-KERNEL.
 *
 * Freestanding (no CRT, no Microsoft DLL, no OS imports). Implements the
 * WinPE CUI surface directly: serial console via COM1 port I/O, deterministic
 * tick clock, bump heap, page-pool virtual memory, module/export lookup, and
 * an ExitProcess hook supplied by the host loader.
 *
 * Build (see rustnt/scripts/build-own-dll.sh):
 *   x86_64-w64-mingw32-gcc -Os -fno-stack-protector -fno-builtin \
 *     -nostdlib -shared -Wl,-e,DllMain -Wl,--subsystem,windows \
 *     -Wl,--image-base,0x180000000 -Wl,--enable-reloc-section \
 *     -o kernel32.dll own_kernel32.c
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define STD_ERROR_HANDLE ((u32)-12)
#define STD_OUTPUT_TOKEN 0x1001ULL
#define STD_ERROR_TOKEN 0x1002ULL
#define PROCESS_HEAP_TOKEN 0x2001ULL

#define ERROR_NOT_ENOUGH_MEMORY 8u
#define ERROR_INVALID_PARAMETER 87u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_PROC_NOT_FOUND 127u
#define ERROR_ENVVAR_NOT_FOUND 203u
#define FILE_TYPE_CHAR 2u
#define FILE_TYPE_UNKNOWN 0u
#define MEM_RELEASE 0x8000u
#define PAGE_SIZE 4096u

#ifndef COSM_DLL_VARIANT
#define COSM_DLL_VARIANT 0
#endif

static u64 g_base;
static void *g_services;
static u32 g_last_error;
static u64 g_tick_ms = 1000;

static u8 g_heap[8192] __attribute__((aligned(16)));
static u32 g_heap_off;
static u8 g_vm[16384] __attribute__((aligned(4096)));
static u32 g_vm_off;

struct HostServices {
    void (*exit_process)(u32 code);
};

static char g_cmdline[] = "winpe_cui.exe --cosm";
static const char g_env_cosm[] = "COSM";
static const char g_env_rustnt[] = "RUSTNT";
static const char g_env_cosm_value[] = "sovereign";
static const char g_env_rustnt_value[] = "winpe";

static inline void outb(u16 port, u8 val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline u8 inb(u16 port) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static void serial_putc(char c) {
    while ((inb(0x3FD) & 0x20) == 0) {
    }
    outb(0x3F8, (u8)c);
}

static void serial_write(const char *buf, u32 len) {
    for (u32 i = 0; i < len; i++) {
        if (buf[i] == '\n') {
            serial_putc('\r');
        }
        serial_putc(buf[i]);
    }
}

static void serial_puts(const char *s) {
    u32 n = 0;
    while (s[n]) {
        n++;
    }
    serial_write(s, n);
}

static int ascii_eq_ignore_case(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca + 32);
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb + 32);
        }
        if (ca != cb) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

__declspec(dllexport) void __stdcall SetLastError(u32 code) {
    g_last_error = code;
}

__declspec(dllexport) u32 __stdcall GetLastError(void) {
    return g_last_error;
}

__declspec(dllexport) u64 __stdcall GetStdHandle(u32 which) {
    if (which == STD_OUTPUT_HANDLE) {
        return STD_OUTPUT_TOKEN;
    }
    if (which == STD_ERROR_HANDLE) {
        return STD_ERROR_TOKEN;
    }
    return ~0ULL;
}

__declspec(dllexport) u32 __stdcall GetFileType(u64 handle) {
    if (handle == STD_OUTPUT_TOKEN || handle == STD_ERROR_TOKEN) {
        return FILE_TYPE_CHAR;
    }
    return FILE_TYPE_UNKNOWN;
}

__declspec(dllexport) int __stdcall WriteFile(
    u64 handle,
    const void *buf,
    u32 len,
    u32 *written,
    void *overlapped) {
    (void)overlapped;
    if ((handle == STD_OUTPUT_TOKEN || handle == STD_ERROR_TOKEN) && buf) {
        serial_write((const char *)buf, len);
        if (written) {
            *written = len;
        }
        return 1;
    }
    if (written) {
        *written = 0;
    }
    return 0;
}

__declspec(dllexport) int __stdcall WriteConsoleA(
    u64 handle,
    const void *buf,
    u32 len,
    u32 *written,
    void *reserved) {
    return WriteFile(handle, buf, len, written, reserved);
}

__declspec(dllexport) char *__stdcall GetCommandLineA(void) {
    return g_cmdline;
}

__declspec(dllexport) u32 __stdcall GetEnvironmentVariableA(
    const char *name,
    char *buf,
    u32 size) {
    if (!name) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    const char *value = 0;
    if (ascii_eq_ignore_case(name, g_env_cosm)) {
        value = g_env_cosm_value;
    } else if (ascii_eq_ignore_case(name, g_env_rustnt)) {
        value = g_env_rustnt_value;
    }
    if (!value) {
        g_last_error = ERROR_ENVVAR_NOT_FOUND;
        return 0;
    }
    u32 vlen = 0;
    while (value[vlen]) {
        vlen++;
    }
    u32 needed = vlen + 1;
    if (!buf || size == 0) {
        return needed;
    }
    if (size < needed) {
        g_last_error = ERROR_INSUFFICIENT_BUFFER;
        return needed;
    }
    for (u32 i = 0; i <= vlen; i++) {
        buf[i] = value[i];
    }
    return vlen;
}

__declspec(dllexport) u32 __stdcall GetCurrentProcessId(void) {
    return 4;
}

__declspec(dllexport) u32 __stdcall GetCurrentThreadId(void) {
    return 1;
}

__declspec(dllexport) u32 __stdcall GetTickCount(void) {
    return (u32)(g_tick_ms & 0xFFFFFFFFu);
}

__declspec(dllexport) void __stdcall Sleep(u32 ms) {
    g_tick_ms += ms;
    for (volatile int i = 0; i < 10000; i++) {
    }
}

__declspec(dllexport) u64 __stdcall GetProcessHeap(void) {
    return PROCESS_HEAP_TOKEN;
}

__declspec(dllexport) void *__stdcall HeapAlloc(u64 heap, u32 flags, u64 bytes) {
    (void)heap;
    (void)flags;
    if (bytes == 0 || bytes > sizeof(g_heap)) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    u32 size = ((u32)bytes + 15u) & ~15u;
    if (g_heap_off + size > sizeof(g_heap)) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    u8 *p = &g_heap[g_heap_off];
    g_heap_off += size;
    for (u32 i = 0; i < size; i++) {
        p[i] = 0;
    }
    return p;
}

__declspec(dllexport) int __stdcall HeapFree(u64 heap, u32 flags, void *mem) {
    (void)heap;
    (void)flags;
    (void)mem;
    return 1;
}

__declspec(dllexport) void *__stdcall VirtualAlloc(
    void *addr,
    u64 size,
    u32 alloc_type,
    u32 protect) {
    (void)addr;
    (void)alloc_type;
    (void)protect;
    if (size == 0) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    u64 rounded = (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
    if (rounded > sizeof(g_vm) || g_vm_off + (u32)rounded > sizeof(g_vm)) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    u8 *p = &g_vm[g_vm_off];
    g_vm_off += (u32)rounded;
    for (u32 i = 0; i < (u32)rounded; i++) {
        p[i] = 0;
    }
    return p;
}

__declspec(dllexport) int __stdcall VirtualFree(void *addr, u64 size, u32 free_type) {
    (void)size;
    u64 p = (u64)addr;
    u64 lo = (u64)&g_vm[0];
    if (free_type == MEM_RELEASE && p >= lo && p < lo + sizeof(g_vm)) {
        return 1;
    }
    g_last_error = ERROR_INVALID_PARAMETER;
    return 0;
}

__declspec(dllexport) u64 __stdcall GetModuleHandleA(const char *name) {
    if (!name) {
        return g_base;
    }
    if (ascii_eq_ignore_case(name, "kernel32.dll") ||
        ascii_eq_ignore_case(name, "winpe_cui.exe")) {
        return g_base;
    }
    g_last_error = ERROR_INVALID_PARAMETER;
    return 0;
}

__declspec(dllexport) void __stdcall ExitProcess(u32 code);
__declspec(dllexport) void *__stdcall GetProcAddress(u64 module, const char *name);

typedef struct {
    const char *name;
    void *addr;
} ExportEntry;

static const ExportEntry g_export_table[] = {
    {"ExitProcess", (void *)ExitProcess},
    {"GetCommandLineA", (void *)GetCommandLineA},
    {"GetCurrentProcessId", (void *)GetCurrentProcessId},
    {"GetCurrentThreadId", (void *)GetCurrentThreadId},
    {"GetEnvironmentVariableA", (void *)GetEnvironmentVariableA},
    {"GetFileType", (void *)GetFileType},
    {"GetLastError", (void *)GetLastError},
    {"GetModuleHandleA", (void *)GetModuleHandleA},
    {"GetProcAddress", (void *)GetProcAddress},
    {"GetProcessHeap", (void *)GetProcessHeap},
    {"GetStdHandle", (void *)GetStdHandle},
    {"GetTickCount", (void *)GetTickCount},
    {"HeapAlloc", (void *)HeapAlloc},
    {"HeapFree", (void *)HeapFree},
    {"SetLastError", (void *)SetLastError},
    {"Sleep", (void *)Sleep},
    {"VirtualAlloc", (void *)VirtualAlloc},
    {"VirtualFree", (void *)VirtualFree},
    {"WriteConsoleA", (void *)WriteConsoleA},
    {"WriteFile", (void *)WriteFile},
};

__declspec(dllexport) void *__stdcall GetProcAddress(u64 module, const char *name) {
    if (module != g_base) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (!name) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    u32 count = (u32)(sizeof(g_export_table) / sizeof(g_export_table[0]));
    for (u32 i = 0; i < count; i++) {
        if (streq(name, g_export_table[i].name)) {
            return g_export_table[i].addr;
        }
    }
    g_last_error = ERROR_PROC_NOT_FOUND;
    return 0;
}

__declspec(dllexport) void __stdcall ExitProcess(u32 code) {
    struct HostServices *svc = (struct HostServices *)g_services;
    if (svc && svc->exit_process) {
        svc->exit_process(code);
    }
    for (;;) {
    }
}

__declspec(dllexport) void __stdcall CosmDllAttach(u64 base, void *services) {
    g_base = base;
    g_services = services;
}

__declspec(dllexport) int __stdcall DllMain(u64 base, u32 reason, void *reserved) {
    (void)reserved;
    if (base) {
        g_base = base;
    }
    if (reason == 1) {
#if COSM_DLL_VARIANT == 1
        serial_puts("COSM-DLL: kernel32 alt loaded\n");
#else
        serial_puts("COSM-DLL: kernel32 loaded\n");
#endif
    }
    return 1;
}
