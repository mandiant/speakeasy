// CryptStringToBinaryA and CryptStringToBinaryW cases, one line of results per call, on stdout.
// It runs on Windows to get the reference values for the handler tests of speakeasy.
//
// For each case and each variant, a line holds three calls: "q" is the size query with no
// output buffer, "d" decodes into a 256-byte buffer, and "s" decodes into a buffer one byte
// too small. Each call shows the return value, the last error, *pcbBinary, *pdwSkip, *pdwFlags
// and, for "d" and "s", the bytes that the call wrote. Before each call, the last error is
// EEEEEEEE, *pdwSkip and *pdwFlags are CCCCCCCC and the buffer holds CC bytes. The first lines
// show the strings that CryptBinaryToStringA makes in the hex formats, which some cases decode.
//
// crypt_string_cases.txt is the output on Windows Server 2025 (10.0.26100.32230), the same for x64 and x86.
//
// Built without a CRT or SDK; build_programs.sh in this directory builds it.

typedef unsigned short wchar_t;
typedef void *HANDLE;
typedef unsigned long ULONG;
typedef unsigned char UCHAR;

__declspec(dllimport) int __stdcall CryptStringToBinaryA(const char *, ULONG, ULONG, UCHAR *, ULONG *, ULONG *, ULONG *);
__declspec(dllimport) int __stdcall CryptStringToBinaryW(const wchar_t *, ULONG, ULONG, UCHAR *, ULONG *, ULONG *,
                                                         ULONG *);
__declspec(dllimport) int __stdcall CryptBinaryToStringA(const UCHAR *, ULONG, ULONG, char *, ULONG *);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(ULONG);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void *, ULONG, ULONG *, void *);
__declspec(dllimport) ULONG __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(ULONG);

#define STD_OUTPUT_HANDLE ((ULONG)-11)
#define SENTINEL 0xCCCCCCCCul
#define NO_ERROR_SET 0xEEEEEEEEul

typedef struct {
    ULONG flags;
    const char *text;
    // 0: the string ends with a NUL
    ULONG cch;
} Case;

static const Case cases[] = {
    {0x1, "aGVsbG8=", 0},
    {0x1, "aGVsbG8", 0},
    {0x1, "aGVs bG8=\r\n", 0},
    {0x1, "", 0},
    {0x1, "68656c6c6f", 0},
    {0x1, "aGVsbG8=", 4},
    {0x1, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x0, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x0, "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----", 0},
    {0x0, "junk\r\n-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x0, "-----BEGIN ANYTHING-----\r\naGVsbG8=\r\n-----END ANYTHING-----\r\n", 0},
    {0x0, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END OTHER-----\r\n", 0},
    {0x0, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n", 0},
    {0x0, "aGVsbG8=", 0},
    {0x3, "-----BEGIN NEW CERTIFICATE REQUEST-----\r\naGVsbG8=\r\n-----END NEW CERTIFICATE REQUEST-----\r\n", 0},
    {0x3, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x9, "-----BEGIN X509 CRL-----\r\naGVsbG8=\r\n-----END X509 CRL-----\r\n", 0},
    {0x9, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x6, "aGVsbG8=", 0},
    {0x6, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x6, "68656c6c6f", 0},
    {0x6, "hello world!", 0},
    {0x7, "aGVsbG8=", 0},
    {0x7, "-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n", 0},
    {0x7, "68656c6c6f", 0},
    {0x7, "68 65 6c 6c 6f", 0},
    {0x7, "hello world!", 0},
    {0x2, "hello world!", 0},
    {0x2, "hello", 3},
    {0x4, "68656c6c6f", 0},
    {0x4, "68 65 6c 6c 6f", 0},
    {0x4, "68 65\r\n6c 6c 6f\r\n", 0},
    {0x4, "68\t65  6c", 0},
    {0x4, "6865 6c6c6f", 0},
    {0x4, "68656C6C6F", 0},
    {0x4, "68656c6c6", 0},
    {0x4, "6 8", 0},
    {0x4, "0x68 0x65", 0},
    {0x4, "68:65", 0},
    {0x4, "68656x6c6f", 0},
    {0x4, "", 0},
    {0x4, "68656c6c6f", 4},
    {0x4, "aGVsbG8=", 0},
    {0xc, "68656c6c6f", 0},
    {0xc, "68 65 6c 6c 6f", 0},
    {0xc, "68656c6c6f\r\n", 0},
    {0xc, "68656c6c6", 0},
    {0x8, "68656c6c6f", 0},
    {0x8, "68 65 6c 6c 6f", 0},
    {0x8, "0000    68 65 6c 6c 6f\r\n", 0},
    {0x5, "68 65 6c 6c 6f                                     hello\r\n", 0},
    {0x5, "68 65 6c 6c 6f", 0},
    {0xa, "0000    68 65 6c 6c 6f\r\n", 0},
    {0xa, "68 65 6c 6c 6f", 0},
    {0xb, "0000    68 65 6c 6c 6f                                     hello\r\n", 0},
    {0xd, "68656c6c6f", 0},
    {0xff, "aGVsbG8=", 0},
    {0x20000001, "aGVsbG8=", 0},
    {0x20000001, "aGVs bG8=\r\n", 0},
    {0x20000001, "aGVsbG8", 0},
    {0x20000004, "68 65 6c 6c 6f", 0},
    {0x20000004, "68656c6c6f", 0},
    {0x2000000c, "68656c6c6f", 0},
    {0x40000001, "aGVsbG8=", 0},
    {0xa, "0000\t68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32\r\n0010\t33 34 35 36\r\n", 0},
    {0xa, "0000\t68 65 6c 6c 6f", 0},
    {0xa, "12345678\t68 65", 0},
    {0xa, "00\t68 65", 0},
    {0xa, "0010 68 65", 0},
    {0xa, "zzzz\t68 65", 0},
    {0xa, "0000\t68\r\n0000\t65\r\n", 0},
    {0xa, "0000\t6865", 0},
    {0x5, "68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32   hello, world 012\r\n33 34 35 36                                        3456\r\n", 0},
    {0x5, "68 65                                              ab cd\r\n", 0},
    {0x5, "68 65   ab\r\n", 0},
    {0x5, "68 65   he\r\n", 0},
    {0x5, "68 65                                              zz\r\n", 0},
    {0x5, "6865                                               he\r\n", 0},
    {0x5, "68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32 33 hello\r\n", 0},
    {0xb, "0000\t68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32   hello, world 012\r\n0010\t33 34 35 36                                        3456\r\n", 0},
    {0xb, "0000\t68 65   ab\r\n", 0},
    {0xb, "0000\t68 65                                              ab cd\r\n", 0},
    {0x4, "0000\t68 65", 0},
    {0x4, "68 65                                              he\r\n", 0},
    {0xc, "68 65                                              he\r\n", 0},
    {0xc, "0000\t68 65", 0},
    {0x8, "0000\t68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32\r\n0010\t33 34 35 36\r\n", 0},
    {0x8, "68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32   hello, world 012\r\n33 34 35 36                                        3456\r\n", 0},
    {0x8, "0000\t68 65 6c 6c 6f 2c 20 77  6f 72 6c 64 20 30 31 32   hello, world 012\r\n0010\t33 34 35 36                                        3456\r\n", 0},
    {0x8, "68 65                                              ab cd\r\n", 0},
    {0x8, "zz", 0},
    {0xd, "aGVsbG8=", 0},
    {0xd, "aGVsbG8", 0},
    {0xd, "-_-_", 0},
    {0xd, "+/+/", 0},
    {0xd, "aGVs bG8=\r\n", 0},
    {0xd, "-_8=", 0},
    {0x1, "-_-_", 0},
    {0x6, "-_-_", 0},
    {0x7, "-_-_", 0},
    {0x0, "-----BEGIN X-----\r\n-_-_\r\n-----END X-----\r\n", 0},
};

static char out[1 << 17];
static ULONG used;
static UCHAR buffer[256];
static wchar_t wide[512];
static char text[2048];

static void put(const char *s) {
    while (*s)
        out[used++] = *s++;
}

static void put_hex(ULONG value, int digits) {
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = digits - 1; i >= 0; i--)
        out[used++] = hex[(value >> (i * 4)) & 0xF];
}

static void put_dword(const char *name, ULONG value) {
    put(" ");
    put(name);
    put("=");
    put_hex(value, 8);
}

static void put_escaped(const char *s, ULONG n) {
    ULONG i;
    for (i = 0; i < n; i++) {
        if (s[i] == '\r')
            put("\\r");
        else if (s[i] == '\n')
            put("\\n");
        else if (s[i] == '\t')
            put("\\t");
        else if (s[i] == '\\')
            put("\\\\");
        else if (s[i] < 0x20 || s[i] > 0x7E) {
            put("\\x");
            put_hex((UCHAR)s[i], 2);
        } else
            out[used++] = s[i];
    }
}

static ULONG length(const char *s) {
    ULONG n = 0;
    while (s[n])
        n++;
    return n;
}

static void fill(UCHAR value) {
    volatile UCHAR *p = buffer;
    ULONG i;
    for (i = 0; i < sizeof(buffer); i++)
        p[i] = value;
}

// call: mode 0 queries the size, mode 1 decodes, mode 2 decodes into a buffer of size - 1
static ULONG call(int is_wide, const Case *c, int mode, ULONG size) {
    ULONG cb = mode == 0 ? 0 : mode == 1 ? sizeof(buffer) : size - 1;
    ULONG skip = SENTINEL, flags = SENTINEL, error;
    UCHAR *target = mode == 0 ? 0 : buffer;
    int ret;
    ULONG i, shown;
    fill(0xCC);
    SetLastError(NO_ERROR_SET);
    if (is_wide)
        ret = CryptStringToBinaryW(wide, c->cch, c->flags, target, &cb, &skip, &flags);
    else
        ret = CryptStringToBinaryA(c->text, c->cch, c->flags, target, &cb, &skip, &flags);
    error = GetLastError();
    put(mode == 0 ? " | q:" : mode == 1 ? " | d:" : " | s:");
    put_dword("ret", ret);
    put_dword("err", error);
    put_dword("cb", cb);
    put_dword("skip", skip);
    put_dword("flags", flags);
    if (mode != 0) {
        // the bytes up to the last one that is not CC, at most 64
        shown = 0;
        for (i = 0; i < 64; i++)
            if (buffer[i] != 0xCC)
                shown = i + 1;
        put(" data=");
        for (i = 0; i < shown; i++)
            put_hex(buffer[i], 2);
    }
    return ret ? cb : 0;
}

static void run_case(int index, int is_wide) {
    const Case *c = &cases[index];
    ULONG i, n, size;
    if (is_wide) {
        n = length(c->text);
        for (i = 0; i <= n; i++)
            wide[i] = (UCHAR)c->text[i];
    }
    put(is_wide ? "W " : "A ");
    put_hex(index, 2);
    put_dword("format", c->flags);
    put_dword("cch", c->cch);
    put(" text=\"");
    put_escaped(c->text, length(c->text));
    put("\"");
    size = call(is_wide, c, 0, 0);
    call(is_wide, c, 1, 0);
    if (size > 1)
        call(is_wide, c, 2, size);
    put("\r\n");
}

static void show_encodings(void) {
    static const UCHAR data[20] = "hello, world 0123456";
    static const ULONG formats[] = {0x4, 0x5, 0xa, 0xb, 0xc};
    ULONG i, n;
    for (i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
        n = sizeof(text);
        put("E");
        put_dword("format", formats[i]);
        if (CryptBinaryToStringA(data, sizeof(data), formats[i], text, &n)) {
            put(" text=\"");
            put_escaped(text, n);
            put("\"");
        } else {
            put_dword("err", GetLastError());
        }
        put("\r\n");
    }
}

int main(void) {
    ULONG written;
    int i;
    show_encodings();
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        run_case(i, 0);
        run_case(i, 1);
    }
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out, used, &written, 0);
    return 0;
}
