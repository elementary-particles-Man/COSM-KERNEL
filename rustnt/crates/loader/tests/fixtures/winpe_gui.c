/* WinPE GUI probe fixture for RustNT / COSM-KERNEL.
 *
 * Freestanding PE32+ console-subsystem executable importing clean-room
 * kernel32.dll, user32.dll, and gdi32.dll. It creates a window, paints a
 * solid brush fill plus text through GDI, exercises messages/timers, and
 * destroys the window. All rendering is routed through the host Xwin
 * adapter; nothing is written directly to a framebuffer.
 *
 * Build:
 *   x86_64-w64-mingw32-gcc -Os -fno-stack-protector -fno-builtin \
 *     -nostdlib -nostartfiles -Wl,-e,winpe_gui_entry \
 *     -Wl,--subsystem,console -o winpe_gui.exe winpe_gui.c \
 *     -lkernel32 -luser32 -lgdi32
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define SW_SHOW 5u
#define WM_PAINT 0x000Fu
#define WM_USER 0x0400u

typedef struct {
    i32 left;
    i32 top;
    i32 right;
    i32 bottom;
} RECT;

__declspec(dllimport) u64 __stdcall GetStdHandle(u32 n);
__declspec(dllimport) int __stdcall WriteFile(u64 h, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void __stdcall ExitProcess(u32 code);

__declspec(dllimport) u64 __stdcall CreateWindowExA(
    u32 ex_style, const char *cls, const char *title, u32 style,
    i32 x, i32 y, i32 w, i32 h, u64 parent, u64 menu, u64 inst, void *param);
__declspec(dllimport) int __stdcall DestroyWindow(u64 hwnd);
__declspec(dllimport) int __stdcall ShowWindow(u64 hwnd, i32 cmd);
__declspec(dllimport) int __stdcall IsWindowVisible(u64 hwnd);
__declspec(dllimport) int __stdcall GetClientRect(u64 hwnd, RECT *rect);
__declspec(dllimport) int __stdcall InvalidateRect(u64 hwnd, const RECT *rect, int erase);
__declspec(dllimport) int __stdcall PostMessageA(u64 hwnd, u32 msg, u64 wp, u64 lp);
__declspec(dllimport) u64 __stdcall SendMessageA(u64 hwnd, u32 msg, u64 wp, u64 lp);
__declspec(dllimport) u64 __stdcall SetTimer(u64 hwnd, u64 id, u32 elapse, void *cb);
__declspec(dllimport) int __stdcall KillTimer(u64 hwnd, u64 id);
__declspec(dllimport) u64 __stdcall BeginPaint(u64 hwnd, void *ps);
__declspec(dllimport) int __stdcall EndPaint(u64 hwnd, const void *ps);

__declspec(dllimport) u64 __stdcall CreateSolidBrush(u32 color);
__declspec(dllimport) u64 __stdcall SelectObject(u64 hdc, u64 obj);
__declspec(dllimport) int __stdcall DeleteObject(u64 obj);
__declspec(dllimport) int __stdcall FillRect(u64 hdc, const RECT *rect, u64 brush);
__declspec(dllimport) int __stdcall TextOutA(u64 hdc, i32 x, i32 y, const char *text, i32 len);

static u64 g_out;
static u32 g_written;

static u32 slen(const char *s) {
    u32 n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

static void puts_(const char *s) {
    WriteFile(g_out, s, slen(s), &g_written, 0);
}

static void put_dec(u64 v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        puts_("0");
        return;
    }
    while (v && n < 24) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    char out[24];
    int m = 0;
    while (n) {
        out[m++] = tmp[--n];
    }
    out[m] = 0;
    puts_(out);
}

static void put_hex(u64 v) {
    static const char digits[] = "0123456789abcdef";
    char out[19];
    out[0] = '0';
    out[1] = 'x';
    int started = 0;
    int p = 2;
    for (int i = 15; i >= 0; i--) {
        u32 nib = (u32)((v >> (i * 4)) & 0xf);
        if (nib || started || i == 0) {
            out[p++] = digits[nib];
            started = 1;
        }
    }
    out[p] = 0;
    puts_(out);
}

static void key_val(const char *key, u64 val) {
    puts_(key);
    puts_("=");
    put_dec(val);
    puts_("\n");
}

void winpe_gui_entry(void) {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    puts_("WINPE GUI START\n");

    u64 hwnd = CreateWindowExA(
        0, "CosmWindow", "WinPE GUI", 0x00CF0000u,
        10, 20, 64, 48, 0, 0, 0, 0);
    if (!hwnd) {
        puts_("CREATE_WINDOW_FAIL\n");
        ExitProcess(1);
    }
    key_val("hwnd", hwnd);

    int show_prev = ShowWindow(hwnd, SW_SHOW);
    key_val("show_prev", (u64)(u32)show_prev);
    key_val("visible", (u64)(u32)IsWindowVisible(hwnd));

    RECT rc;
    int got_rect = GetClientRect(hwnd, &rc);
    puts_("client=");
    put_dec((u64)(u32)(rc.right - rc.left));
    puts_("x");
    put_dec((u64)(u32)(rc.bottom - rc.top));
    puts_(" got=");
    put_dec((u64)(u32)got_rect);
    puts_("\n");

    int invalidated = InvalidateRect(hwnd, 0, 1);
    key_val("invalidated", (u64)(u32)invalidated);

    u64 ps[8];
    for (int i = 0; i < 8; i++) {
        ps[i] = 0;
    }
    u64 hdc = BeginPaint(hwnd, ps);
    puts_("paint_begin=");
    put_dec(hdc != 0);
    puts_(" hdc=");
    put_hex(hdc);
    puts_("\n");

    u64 brush = CreateSolidBrush(0x00E8EEF5u);
    u64 prev = SelectObject(hdc, brush);
    RECT fill = {8, 8, 56, 40};
    int filled = FillRect(hdc, &fill, brush);
    int text_ok = TextOutA(hdc, 12, 20, "COSM XWIN", 9);
    int deleted = DeleteObject(brush);
    SelectObject(hdc, prev);
    int ended = EndPaint(hwnd, ps);

    key_val("paint_filled", (u64)(u32)filled);
    key_val("paint_text", (u64)(u32)text_ok);
    key_val("brush_deleted", (u64)(u32)deleted);
    key_val("paint_end", (u64)(u32)ended);

    u64 timer = SetTimer(hwnd, 7, 250, 0);
    key_val("timer", timer);
    int post = PostMessageA(hwnd, WM_USER + 1, 0x1234, 0x5678);
    key_val("post", (u64)(u32)post);
    u64 send = SendMessageA(hwnd, WM_USER + 2, 0xAAAA, 0xBBBB);
    puts_("send=");
    put_hex(send);
    puts_("\n");
    int killed = KillTimer(hwnd, 7);
    key_val("timer_kill", (u64)(u32)killed);
    key_val("visible_before_destroy", (u64)(u32)IsWindowVisible(hwnd));

    int destroyed = DestroyWindow(hwnd);
    key_val("destroyed", (u64)(u32)destroyed);
    key_val("visible_after_destroy", (u64)(u32)IsWindowVisible(hwnd));

    puts_("WINPE GUI OK\n");
    ExitProcess(42);
    for (;;) {
    }
}
