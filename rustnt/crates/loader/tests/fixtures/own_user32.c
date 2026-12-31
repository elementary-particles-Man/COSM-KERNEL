/* Clean-room user32.dll-compatible PE32+ DLL for RustNT / COSM-KERNEL.
 * Routes window lifecycle, messages, timers, and paint boundaries through
 * the host Xwin adapter services. Freestanding, no OS imports. */

#define COSM_DLL_BANNER "COSM-DLL: user32 loaded\n"
#include "own_gui_common.h"

typedef struct {
    i32 left;
    i32 top;
    i32 right;
    i32 bottom;
} RECT;

static u32 cstr_len(const char *s) {
    u32 n = 0;
    if (!s) {
        return 0;
    }
    while (s[n]) {
        n++;
    }
    return n;
}

__declspec(dllexport) u64 __stdcall CreateWindowExA(
    u32 ex_style,
    const char *cls,
    const char *title,
    u32 style,
    i32 x,
    i32 y,
    i32 w,
    i32 h,
    u64 parent,
    u64 menu,
    u64 instance,
    void *param) {
    (void)ex_style;
    (void)style;
    (void)parent;
    (void)menu;
    (void)instance;
    (void)param;
    if (!g_services || !g_services->create_surface) {
        return 0;
    }
    if (w <= 0 || h <= 0) {
        return 0;
    }
    return g_services->create_surface(
        x, y, (u32)w, (u32)h, cls, cstr_len(cls), title, cstr_len(title));
}

__declspec(dllexport) int __stdcall DestroyWindow(u64 hwnd) {
    if (!g_services || !g_services->destroy_surface) {
        return 0;
    }
    return g_services->destroy_surface(hwnd);
}

__declspec(dllexport) int __stdcall ShowWindow(u64 hwnd, i32 cmd) {
    if (!g_services || !g_services->show_window) {
        return 0;
    }
    return g_services->show_window(hwnd, cmd);
}

__declspec(dllexport) int __stdcall IsWindowVisible(u64 hwnd) {
    if (!g_services || !g_services->is_visible) {
        return 0;
    }
    return g_services->is_visible(hwnd);
}

__declspec(dllexport) int __stdcall GetClientRect(u64 hwnd, RECT *rect) {
    if (!g_services || !g_services->get_client_rect || !rect) {
        return 0;
    }
    i32 out[4];
    if (!g_services->get_client_rect(hwnd, out)) {
        return 0;
    }
    rect->left = out[0];
    rect->top = out[1];
    rect->right = out[2];
    rect->bottom = out[3];
    return 1;
}

__declspec(dllexport) int __stdcall InvalidateRect(u64 hwnd, const RECT *rect, int erase) {
    (void)rect;
    (void)erase;
    if (!g_services || !g_services->post_message) {
        return 0;
    }
    return g_services->post_message(hwnd, 0x000Fu, 0, 0);
}

__declspec(dllexport) int __stdcall PostMessageA(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    if (!g_services || !g_services->post_message) {
        return 0;
    }
    return g_services->post_message(hwnd, msg, wp, lp);
}

__declspec(dllexport) u64 __stdcall SendMessageA(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    if (!g_services || !g_services->send_message) {
        return 0;
    }
    return g_services->send_message(hwnd, msg, wp, lp);
}

__declspec(dllexport) u64 __stdcall SetTimer(u64 hwnd, u64 id, u32 elapse, void *cb) {
    if (!g_services || !g_services->set_timer) {
        return 0;
    }
    return g_services->set_timer(hwnd, id, elapse, cb);
}

__declspec(dllexport) int __stdcall KillTimer(u64 hwnd, u64 id) {
    if (!g_services || !g_services->kill_timer) {
        return 0;
    }
    return g_services->kill_timer(hwnd, id);
}

__declspec(dllexport) u64 __stdcall BeginPaint(u64 hwnd, void *paint_struct) {
    (void)paint_struct;
    if (!g_services || !g_services->begin_paint) {
        return 0;
    }
    return g_services->begin_paint(hwnd);
}

__declspec(dllexport) int __stdcall EndPaint(u64 hwnd, const void *paint_struct) {
    (void)paint_struct;
    if (!g_services || !g_services->end_paint) {
        return 0;
    }
    return g_services->end_paint(hwnd);
}

__declspec(dllexport) int __stdcall FillRect(u64 hdc, const RECT *rect, u64 brush) {
    if (!g_services || !g_services->gdi_fill || !rect) {
        return 0;
    }
    u32 color = ((brush & 0xFFFF000000000000ULL) == 0x5000000000000000ULL)
                    ? (u32)brush
                    : 0;
    return g_services->gdi_fill(
        hdc, rect->left, rect->top, rect->right, rect->bottom, color);
}
