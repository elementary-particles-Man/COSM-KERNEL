/* Clean-room gdi32.dll-compatible PE32+ DLL for RustNT / COSM-KERNEL.
 * Brush objects live in this DLL; drawing commands are forwarded to the
 * host Xwin adapter services. Freestanding, no OS imports. */

#define COSM_DLL_BANNER "COSM-DLL: gdi32 loaded\n"
#include "own_gui_common.h"

typedef struct {
    i32 left;
    i32 top;
    i32 right;
    i32 bottom;
} RECT;

#define BRUSH_TAG 0x5000000000000000ULL
static u64 g_selected_brush;

static int is_brush(u64 obj) {
    return (obj & 0xFFFF000000000000ULL) == BRUSH_TAG;
}

__declspec(dllexport) u64 __stdcall CreateSolidBrush(u32 color) {
    return BRUSH_TAG | (u64)color;
}

__declspec(dllexport) u64 __stdcall SelectObject(u64 hdc, u64 obj) {
    (void)hdc;
    u64 prev = g_selected_brush;
    if (is_brush(obj)) {
        g_selected_brush = obj;
    }
    return prev;
}

__declspec(dllexport) int __stdcall DeleteObject(u64 obj) {
    return is_brush(obj) ? 1 : 0;
}

__declspec(dllexport) int __stdcall TextOutA(u64 hdc, i32 x, i32 y, const char *text, i32 len) {
    if (!g_services || !g_services->gdi_text || !text || len <= 0) {
        return 0;
    }
    u32 color = is_brush(g_selected_brush) ? (u32)g_selected_brush : 0;
    return g_services->gdi_text(hdc, x, y, color, text, (u32)len);
}
