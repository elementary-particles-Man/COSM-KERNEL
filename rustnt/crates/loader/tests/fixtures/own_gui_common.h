/* Shared definitions for the clean-room GUI DLLs (user32.dll / gdi32.dll).
 * Freestanding: no CRT, no OS imports, no Microsoft DLLs. The host loader
 * passes a HostServices table through the CosmDllAttach export. */

#ifndef COSM_OWN_GUI_COMMON_H
#define COSM_OWN_GUI_COMMON_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;

#ifndef COSM_DLL_BANNER
#define COSM_DLL_BANNER "COSM-DLL: gui loaded\n"
#endif

struct HostServices {
    void (*exit_process)(u32 code);
    u64 (*create_surface)(i32 x, i32 y, u32 w, u32 h,
                          const char *cls, u32 cls_len,
                          const char *title, u32 title_len);
    int (*destroy_surface)(u64 surface);
    int (*show_window)(u64 hwnd, i32 cmd);
    int (*is_visible)(u64 hwnd);
    int (*get_client_rect)(u64 hwnd, i32 *out4);
    u64 (*begin_paint)(u64 hwnd);
    int (*end_paint)(u64 hwnd);
    int (*gdi_fill)(u64 hdc, i32 left, i32 top, i32 right, i32 bottom, u32 color);
    int (*gdi_text)(u64 hdc, i32 x, i32 y, u32 color, const char *text, u32 len);
    int (*post_message)(u64 hwnd, u32 msg, u64 wp, u64 lp);
    u64 (*send_message)(u64 hwnd, u32 msg, u64 wp, u64 lp);
    u64 (*set_timer)(u64 hwnd, u64 id, u32 elapse, const void *cb);
    int (*kill_timer)(u64 hwnd, u64 id);
};

static u64 g_base;
static struct HostServices *g_services;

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

static void serial_puts(const char *s) {
    while (*s) {
        if (*s == '\n') {
            serial_putc('\r');
        }
        serial_putc(*s++);
    }
}

__declspec(dllexport) void __stdcall CosmDllAttach(u64 base, void *services) {
    g_base = base;
    g_services = (struct HostServices *)services;
}

__declspec(dllexport) int __stdcall DllMain(u64 base, u32 reason, void *reserved) {
    (void)reserved;
    if (base) {
        g_base = base;
    }
    if (reason == 1) {
        serial_puts(COSM_DLL_BANNER);
    }
    return 1;
}

#endif
