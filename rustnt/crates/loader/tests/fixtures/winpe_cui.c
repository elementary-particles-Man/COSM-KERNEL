/* WinPE CUI probe fixture for RustNT / COSM-KERNEL.
 *
 * Freestanding (no C runtime) PE32+ console executable. Imports only the
 * clean-room kernel32 surface implemented by the RustNT/COSM-KERNEL host.
 * Build:
 *   x86_64-w64-mingw32-gcc -Os -fno-stack-protector -fno-builtin \
 *     -nostdlib -nostartfiles -Wl,-e,winpe_entry -Wl,--subsystem,console \
 *     -o winpe_cui.exe winpe_cui.c -lkernel32
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_RELEASE 0x8000u
#define PAGE_READWRITE 0x04u

__declspec(dllimport) u64 __stdcall GetStdHandle(u32 n);
__declspec(dllimport) int __stdcall WriteFile(u64 h, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void __stdcall ExitProcess(u32 code);
__declspec(dllimport) u32 __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(u32 code);
__declspec(dllimport) char *__stdcall GetCommandLineA(void);
__declspec(dllimport) u32 __stdcall GetEnvironmentVariableA(const char *name, char *buf, u32 size);
__declspec(dllimport) u32 __stdcall GetCurrentProcessId(void);
__declspec(dllimport) u32 __stdcall GetCurrentThreadId(void);
__declspec(dllimport) u32 __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall Sleep(u32 ms);
__declspec(dllimport) u64 __stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(u64 heap, u32 flags, u64 bytes);
__declspec(dllimport) int __stdcall HeapFree(u64 heap, u32 flags, void *mem);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *addr, u64 size, u32 type, u32 prot);
__declspec(dllimport) int __stdcall VirtualFree(void *addr, u64 size, u32 type);
__declspec(dllimport) u64 __stdcall GetModuleHandleA(const char *name);
__declspec(dllimport) void *__stdcall GetProcAddress(u64 module, const char *name);
__declspec(dllimport) u32 __stdcall GetFileType(u64 handle);

static u64 out_handle;
static u32 written;
static char out_buf[4096];
static u32 out_len;

static void flush_out(void) {
    if (out_len) {
        WriteFile(out_handle, out_buf, out_len, &written, 0);
        out_len = 0;
    }
}

static void putc_(char c) {
    if (out_len + 1 >= sizeof(out_buf)) {
        flush_out();
    }
    out_buf[out_len++] = c;
}

static void puts_(const char *s) {
    while (*s) {
        putc_(*s++);
    }
}

static void put_dec(u64 v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        putc_('0');
        return;
    }
    while (v && n < 24) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n) {
        putc_(tmp[--n]);
    }
}

static void put_hex(u64 v) {
    static const char digits[] = "0123456789abcdef";
    puts_("0x");
    int started = 0;
    for (int i = 15; i >= 0; i--) {
        u32 nib = (u32)((v >> (i * 4)) & 0xf);
        if (nib || started || i == 0) {
            putc_(digits[nib]);
            started = 1;
        }
    }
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

static void line(const char *key, const char *value) {
    puts_(key);
    puts_("=");
    puts_(value);
    puts_("\n");
}

void winpe_entry(void) {
    out_handle = GetStdHandle(STD_OUTPUT_HANDLE);

    puts_("WINPE CUI START\n");

    char *cmd = GetCommandLineA();
    line("cmdline", cmd ? cmd : "(null)");

    char env[64];
    u32 n = GetEnvironmentVariableA("COSM", env, sizeof(env));
    if (n && n < sizeof(env)) {
        env[n] = 0;
        line("env.COSM", env);
    } else {
        line("env.COSM", "(missing)");
    }
    n = GetEnvironmentVariableA("RUSTNT", env, sizeof(env));
    if (n && n < sizeof(env)) {
        env[n] = 0;
        line("env.RUSTNT", env);
    } else {
        line("env.RUSTNT", "(missing)");
    }
    SetLastError(0);
    n = GetEnvironmentVariableA("MISSING", env, sizeof(env));
    puts_("env.MISSING.len=");
    put_dec(n);
    puts_(" err=");
    put_dec(GetLastError());
    puts_("\n");

    SetLastError(77);
    puts_("last_error=");
    put_dec(GetLastError());
    puts_("\n");

    puts_("pid=");
    put_dec(GetCurrentProcessId());
    puts_(" tid=");
    put_dec(GetCurrentThreadId());
    puts_(" filetype=");
    put_dec(GetFileType(out_handle));
    puts_("\n");

    u32 t0 = GetTickCount();
    Sleep(250);
    u32 t1 = GetTickCount();
    puts_("tick_delta=");
    put_dec(t1 - t0);
    puts_("\n");

    u64 heap = GetProcessHeap();
    u8 *mem = (u8 *)HeapAlloc(heap, 0, 64);
    if (mem) {
        for (int i = 0; i < 64; i++) {
            mem[i] = (u8)i;
        }
        puts_("heap_sum=");
        put_dec(mem[0] + mem[31] + mem[63]);
        puts_(" free=");
        put_dec(HeapFree(heap, 0, mem));
        puts_("\n");
    } else {
        puts_("heap_alloc=FAIL\n");
    }

    u8 *vm = (u8 *)VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (vm) {
        vm[0] = 0x5a;
        vm[4095] = 0xa5;
        puts_("vm=");
        put_hex((u64)vm);
        puts_(" vm_sum=");
        put_dec(vm[0] + vm[4095]);
        puts_(" free=");
        put_dec(VirtualFree(vm, 0, MEM_RELEASE));
        puts_("\n");
    } else {
        puts_("vm_alloc=FAIL\n");
    }

    u64 kmod = GetModuleHandleA("kernel32.dll");
    puts_("kernel32=");
    put_hex(kmod);
    puts_("\n");
    void *p_write = GetProcAddress(kmod, "WriteFile");
    puts_("proc.WriteFile=");
    put_hex((u64)p_write);
    puts_(" nonnull=");
    put_dec(p_write != 0);
    puts_("\n");
    SetLastError(0);
    void *p_missing = GetProcAddress(kmod, "NoSuchExport");
    puts_("proc.missing=");
    put_hex((u64)p_missing);
    puts_(" err=");
    put_dec(GetLastError());
    puts_("\n");

    if (streq(cmd ? cmd : "", "winpe_cui.exe --cosm")) {
        puts_("cmdline_match=1\n");
    } else {
        puts_("cmdline_match=0\n");
    }

    puts_("WINPE CUI OK\n");
    flush_out();
    ExitProcess(42);
    for (;;) {
    }
}
