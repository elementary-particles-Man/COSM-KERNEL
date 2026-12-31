/* Negative fixture: PE importing a Microsoft OS DLL (ADVAPI32.dll).
 * cosm-app must reject this payload; no Microsoft system DLLs are allowed. */
typedef unsigned int u32;
__declspec(dllimport) int __stdcall GetUserNameA(char *buf, u32 *size);

void winpe_bad_import_entry(void) {
    char buf[64];
    u32 n = sizeof(buf);
    GetUserNameA(buf, &n);
    for (;;) {
    }
}
