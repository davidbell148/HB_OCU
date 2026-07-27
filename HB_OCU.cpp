/* 
HEBDEN BRIDGE OCU - OPTIMIZED VERSION v1.34
 v1.34 Several enhancements added by CoPilot to fix issues with screen redraw when logging in remotely
 v1.33 Machine lock and HASH check
 v1.32 Mouse curser hidden
 v1.31 SetBerthContent() called BEFORE serial send
 v1.3 Performance optimization: Reduced paint calls and regional invalidation
 Previous versions: See original file for complete history

*/

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>
#include <fstream>
#include <unordered_map>
#include <algorithm>
#include <gdiplus.h>
#include <thread>
#include <cstdarg>

#include "resource.h"

#include <wincrypt.h>
#include <iostream>
#include <sstream>
#include <iomanip>

using std::min;
using std::max;

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdiplus.lib")

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

#define MAX_LOADSTRING 100

// Logging helpers
static std::string LogPath()
{
    char buf[MAX_PATH] = {};
    GetTempPathA(MAX_PATH, buf);
    std::string p = std::string(buf) + "HB_OCU_startup.log";
    return p;
}

static void AppendLog(const char* fmt, ...)
{
    std::string path = LogPath();
    HANDLE h = CreateFileA(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, nullptr, FILE_END);

    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (n > 0) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char header[128];
        sprintf_s(header, "%04d-%02d-%02d %02d:%02d:%02d.%03d ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        DWORD written = 0;
        WriteFile(h, header, (DWORD)strlen(header), &written, nullptr);
        WriteFile(h, buf, (DWORD)min(n, (int)sizeof(buf)), &written, nullptr);
        WriteFile(h, "\r\n", 2, &written, nullptr);
    }
    CloseHandle(h);
}

LONG WINAPI MyUnhandledExceptionFilter(struct _EXCEPTION_POINTERS* ExceptionInfo)
{
    AppendLog("Unhandled exception code=0x%08x at addr=0x%p",
        ExceptionInfo->ExceptionRecord->ExceptionCode,
        ExceptionInfo->ExceptionRecord->ExceptionAddress);
    return EXCEPTION_CONTINUE_SEARCH;
}

// Convert bytes → hex string
static std::string ToHex(const BYTE* data, size_t len)
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i)
        oss << std::setw(2) << (int)data[i];
    return oss.str();
}

// Compute SHA‑256 hash
static std::string Sha256(const BYTE* data, size_t len)
{
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    BYTE hash[32];
    DWORD hashLen = sizeof(hash);

    if (!CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return "";

    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }

    if (!CryptHashData(hHash, data, (DWORD)len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    std::string result = ToHex(hash, hashLen);

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);

    SecureZeroMemory(hash, sizeof(hash));
    return result;
}

// --------------------------------------------------------------------
// EXPECTED HASH of LICENCE_SECRET
// --------------------------------------------------------------------
static const std::string EXPECTED_SECRET_HASH =
"739e1d060c60b4aee247408c9e1979175728e6d0148edbffacad8a51bea678f3";

// --------------------------------------------------------------------
// DPAPI + Licence Check
// Returns TRUE if licence OK, FALSE if not.
// --------------------------------------------------------------------
bool CheckMachineLock()
{
    const char* LOCK_FILE = "machine_lock.bin";

    // Check file exists
    std::ifstream file(LOCK_FILE, std::ios::binary | std::ios::ate);
    if (!file)
    {
        MessageBoxA(nullptr,
            "Lock file missing.\nThis application is not installed correctly.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: lock file missing");
        return false;
    }

    std::streamsize size = file.tellg();
    if (size <= 0)
    {
        MessageBoxA(nullptr,
            "Lock file empty or unreadable.\nThis application is not installed correctly.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: lock file empty");
        return false;
    }
    file.seekg(0, std::ios::beg);

    std::vector<BYTE> encryptedBlob((size_t)size);
    if (!file.read(reinterpret_cast<char*>(encryptedBlob.data()), size))
    {
        MessageBoxA(nullptr,
            "Failed to read lock file.\nThis application is not installed correctly.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: failed to read lock file");
        return false;
    }
    file.close();

    // DPAPI decrypt
    DATA_BLOB inputBlob;
    inputBlob.pbData = encryptedBlob.data();
    inputBlob.cbData = (DWORD)encryptedBlob.size();

    DATA_BLOB outputBlob = { 0 };

    if (!CryptUnprotectData(
        &inputBlob,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        0,
        &outputBlob))
    {
        MessageBoxA(nullptr,
            "DPAPI decryption failed.\nThis machine is not licensed.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: CryptUnprotectData failed");
        return false;
    }

    if (outputBlob.cbData == 0 || outputBlob.pbData == nullptr)
    {
        if (outputBlob.pbData) LocalFree(outputBlob.pbData);
        MessageBoxA(nullptr,
            "Decrypted licence data empty.\nThis machine is not licensed.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: decrypted data empty");
        return false;
    }

    // Compute SHA‑256 of decrypted secret
    std::string actualHash = Sha256(outputBlob.pbData, outputBlob.cbData);

    // Zero and free DPAPI memory
    SecureZeroMemory(outputBlob.pbData, outputBlob.cbData);
    LocalFree(outputBlob.pbData);

    AppendLog("CheckMachineLock: actualHash=%s", actualHash.c_str());

    // Compare hash
    if (actualHash != EXPECTED_SECRET_HASH)
    {
        MessageBoxA(nullptr,
            "Licence mismatch.\nThis installation is not authorised.",
            "Licence Error",
            MB_ICONERROR);
        AppendLog("CheckMachineLock: mismatch");
        return false;
    }

    AppendLog("CheckMachineLock: OK");
    return true;
}

// Global flag for fullscreen mode
bool g_fullscreen = true;

HINSTANCE hInst;
WCHAR szWindowClass[MAX_LOADSTRING];
HWND g_hMainWnd = nullptr;

HANDLE hSerial = INVALID_HANDLE_VALUE;
HWND hStatus = nullptr;
HWND hEdit = nullptr;
HWND hHeadcodeEdit = nullptr;

// Manual Berth / Description controls and buttons
HWND hBerthEdit = nullptr;
HWND hDescEdit = nullptr;

void SetBerthAt(int col, int row, const std::wstring& name);
void SetBerthAtIndex(int idx, const std::wstring& name);

LRESULT CALLBACK StatusBarSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

static std::wstring g_statusLeft = L"LINK TO NR TD FEED";
static std::wstring g_statusRight = L"";
static COLORREF g_statusRightColor = RGB(0, 160, 0);

void InstallStatusBarSubclass(HWND hStatus)
{
    if (hStatus && IsWindow(hStatus))
    {
        SetWindowSubclass(hStatus, StatusBarSubclassProc, 0, 0);
    }
}

#define WM_CREATE_CUSTOM_CARET (WM_USER + 0x100)
#define WM_USER_BERTH_PAYLOAD  (WM_APP + 300)
#define WM_USER_SET_STATUS     (WM_APP + 301)

struct BerthPayload {
    std::string type;
    std::string payload;
};

int GetStatusBarHeight(HWND hStatus)
{
    if (!hStatus || !IsWindow(hStatus))
        return 0;

    RECT rc{};
    GetWindowRect(hStatus, &rc);
    return rc.bottom - rc.top;
}

LRESULT CALLBACK EditCaretSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData)
{
    switch (msg) {
    case WM_SETFOCUS:
    {
        LRESULT lr = DefSubclassProc(hwnd, msg, wParam, lParam);
        PostMessage(hwnd, WM_CREATE_CUSTOM_CARET, (WPARAM)0, 0);
        return lr;
    }

    case WM_CREATE_CUSTOM_CARET:
    {
        HideCaret(hwnd);
        DestroyCaret();

        int caretWidth = (int)wParam;
        HDC hdc = GetDC(hwnd);
        HFONT hf = (HFONT)SendMessage(hwnd, WM_GETFONT, 0, 0);
        HFONT hOld = (HFONT)SelectObject(hdc, hf ? hf : (HFONT)GetStockObject(DEFAULT_GUI_FONT));
        TEXTMETRIC tm = { 0 };
        GetTextMetrics(hdc, &tm);
        SelectObject(hdc, hOld);
        ReleaseDC(hwnd, hdc);

        int caretHeight = std::max(1, static_cast<int>(tm.tmHeight));

        if (caretWidth <= 0) {
            CreateCaret(hwnd, NULL, 1, caretHeight);
            HideCaret(hwnd);
        }
        else {
            CreateCaret(hwnd, NULL, caretWidth, caretHeight);
            ShowCaret(hwnd);
        }
        return 0;
    }

    case WM_KILLFOCUS:
    {
        LRESULT lr = DefSubclassProc(hwnd, msg, wParam, lParam);
        HideCaret(hwnd);
        DestroyCaret();
        return lr;
    }

    case WM_NCDESTROY:
        HideCaret(hwnd);
        DestroyCaret();
        RemoveWindowSubclass(hwnd, EditCaretSubclassProc, uIdSubclass);
        break;
    }

    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

void SetBerthContent(int idx, const std::wstring& content);

LRESULT CALLBACK StatusBarSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData)
{
    switch (msg)
    {
    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, StatusBarSubclassProc, uIdSubclass);
        break;

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);

        DefSubclassProc(hwnd, msg, wParam, lParam);

        RECT rcFull{};
        GetClientRect(hwnd, &rcFull);

        HBRUSH hBlack = CreateSolidBrush(RGB(0, 0, 0));
        FillRect(hdc, &rcFull, hBlack);

        HFONT hFont = (HFONT)SendMessage(hwnd, WM_GETFONT, 0, 0);
        LOGFONT lf{};
        GetObject(hFont ? hFont : (HFONT)GetStockObject(DEFAULT_GUI_FONT), sizeof(lf), &lf);
        lf.lfWeight = FW_BOLD;

        HFONT hBold = CreateFontIndirect(&lf);
        HFONT hOld = (HFONT)SelectObject(hdc, hBold);

        SetBkMode(hdc, TRANSPARENT);

        RECT rcLeft = rcFull;
        rcLeft.left += 4;

        SetTextColor(hdc, RGB(255, 255, 255));
        DrawTextW(hdc,
            g_statusLeft.c_str(),
            (int)g_statusLeft.size(),
            &rcLeft,
            DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);

        SIZE leftSz{};
        GetTextExtentPoint32W(hdc,
            g_statusLeft.c_str(),
            (int)g_statusLeft.size(),
            &leftSz);

        RECT rcRight = rcFull;
        rcRight.left = rcLeft.left + leftSz.cx + 12;

        SetTextColor(hdc, g_statusRightColor);
        DrawTextW(hdc,
            g_statusRight.c_str(),
            (int)g_statusRight.size(),
            &rcRight,
            DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);

        SelectObject(hdc, hOld);
        DeleteObject(hBold);
        DeleteObject(hBlack);

        EndPaint(hwnd, &ps);
        return 0;
    }

    default:
        break;
    }

    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

constexpr int IDC_BERTH_EDIT = 200;
constexpr int IDC_DESC_EDIT = 201;
constexpr int IDC_INTERPOSE = 202;
constexpr int IDC_CANCEL = 203;

constexpr int gridCols = 82;
constexpr int gridRows = 60;

void SetStatusBarLink(bool ok)
{
    static bool lastState = true;
    static bool firstCall = true;

    bool changed = false;
    if (!firstCall && ok != lastState)
        changed = true;

    lastState = ok;
    firstCall = false;

    if (ok)
    {
        g_statusRight = L"OK";
        g_statusRightColor = RGB(0, 160, 0);
    }
    else
    {
        g_statusRight = L"FAILED";
        g_statusRightColor = RGB(200, 0, 0);
    }

    if (hStatus && IsWindow(hStatus))
        InvalidateRect(hStatus, nullptr, FALSE);

    if (changed)
    {
        std::thread([]() {
            ULONGLONG start = GetTickCount64();
            while (GetTickCount64() - start < 5000)
            {
                Beep(1000, 5000);
            }
            }).detach();
    }
}

std::wstring statusText = L"";
bool logPaused = false;
bool logEnabled = false;
bool g_showDebugGrid = false;

bool g_flash0311 = false;
bool g_flashVisible = true;
ULONGLONG g_flashStart = 0;

static bool TestDrawMapUTF8(HWND hWnd, const char* filename, int anchorCol, int anchorRow);

HBRUSH hBlackBrush = nullptr;
COLORREF berthTextColor = RGB(0, 255, 255);
COLORREF berthLabelColor = RGB(255, 255, 255);
int berthFieldWidth = 0;

std::vector<std::wstring> berthNames;
std::vector<std::wstring> berthContents;
std::vector<POINT> berthPixelOffsets;
static RECT GetBerthPaintRect(HWND hw, int idx);

void SetBerthPixelOffset(int col, int row, int dx, int dy) {
    if (col < 0 || col >= gridCols || row < 0 || row >= gridRows) return;
    int idx = row * gridCols + col;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x = dx;
    berthPixelOffsets[idx].y = dy;
}

void SetBerthPixelOffsetByIndex(int idx, int dx, int dy) {
    if (idx < 0 || idx >= gridCols * gridRows) return;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x = dx;
    berthPixelOffsets[idx].y = dy;
}

void NudgeBerthOffsetByIndex(int idx, int ndx, int ndy) {
    if (idx < 0 || idx >= gridCols * gridRows) return;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x += ndx;
    berthPixelOffsets[idx].y += ndy;
}

static std::wstring NormalizeBerth(const std::wstring& b)
{
    if (b == L"0305") return L"A305";
    return b;
}

POINT GetCellOrigin(HWND hWnd, int col, int row);
void SendCC(const std::string& headcode, const std::wstring& berth);
void SendCB(const std::wstring& berth);

ULONG_PTR g_gdiplusToken = 0;
Gdiplus::Bitmap* g_mapBitmap = nullptr;
bool g_havePngBackground = false;

static void LoadPngBackgroundIfPresent()
{
    if (g_mapBitmap) return;

    HRSRC hRes = FindResource(nullptr, MAKEINTRESOURCE(IDB_MAPPNG), L"PNG");
    if (!hRes) return;

    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) return;

    DWORD size = SizeofResource(nullptr, hRes);
    void* pData = LockResource(hMem);
    if (!pData) return;

    HGLOBAL hBuffer = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!hBuffer) return;

    void* pBuffer = GlobalLock(hBuffer);
    memcpy(pBuffer, pData, size);
    GlobalUnlock(hBuffer);

    IStream* pStream = nullptr;
    CreateStreamOnHGlobal(hBuffer, TRUE, &pStream);

    g_mapBitmap = Gdiplus::Bitmap::FromStream(pStream);
    pStream->Release();

    if (g_mapBitmap && g_mapBitmap->GetLastStatus() == Gdiplus::Ok) {
        g_havePngBackground = true;
    }
    else {
        delete g_mapBitmap;
        g_mapBitmap = nullptr;
        g_havePngBackground = false;
    }
}

#pragma optimize("", off)
static void LoadEmbeddedFont()
{
    static bool loaded = false;
    if (loaded) return;

    HRSRC hRes = FindResource(nullptr, MAKEINTRESOURCE(IDR_INCONSOLATA_TTF), RT_RCDATA);
    if (!hRes) {
        // Non-fatal: fallback to system font
        AppendLog("LoadEmbeddedFont: resource not found");
        return;
    }

    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) {
        AppendLog("LoadEmbeddedFont: LoadResource failed");
        return;
    }

    DWORD size = SizeofResource(nullptr, hRes);
    void* pData = LockResource(hMem);
    if (!pData) {
        AppendLog("LoadEmbeddedFont: LockResource failed");
        return;
    }

    DWORD nFonts = 0;
    HANDLE hFont = AddFontMemResourceEx(pData, size, nullptr, &nFonts);

    if (hFont && nFonts > 0)
        loaded = true;
}
#pragma optimize("", on)

static void HardcodeBerthPlacements()
{
    if ((int)berthNames.size() != gridCols * gridRows) berthNames.assign(gridCols * gridRows, L"");
    if ((int)berthContents.size() != gridCols * gridRows) berthContents.assign(gridCols * gridRows, L"");
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });

    SetBerthAt(78, 1, L"CLCK");
    SetBerthAt(13, 14, L"0313");
    SetBerthPixelOffset(13, 14, -5, -8);
    SetBerthAt(17, 18, L"0314");
    SetBerthPixelOffset(17, 18, -4, -2);
    SetBerthAt(27, 14, L"0315");
    SetBerthPixelOffset(27, 14, -1, -8);
    SetBerthAt(45, 18, L"0319");
    SetBerthPixelOffset(45, 18, +4, -2);
    SetBerthAt(53, 14, L"0321");
    SetBerthPixelOffset(53, 14, +6, -8);
    SetBerthAt(62, 14, L"0323");
    SetBerthPixelOffset(62, 14, 0, -8);
    SetBerthAt(62, 15, L"0317");
    SetBerthPixelOffset(62, 15, 0, -24);
    SetBerthAt(67, 18, L"0320");
    SetBerthPixelOffset(67, 18, -2, -2);
    SetBerthAt(73, 18, L"0322");
    SetBerthPixelOffset(73, 18, -0, -2);
    SetBerthAt(52, 26, L"0318");
    SetBerthPixelOffset(52, 26, -8, +8);
    SetBerthAt(52, 27, L"0337");
    SetBerthPixelOffset(52, 27, -8, -7);
    SetBerthAt(49, 37, L"0338");
    SetBerthPixelOffset(49, 37, +2, +4);
    SetBerthAt(49, 33, L"0339");
    SetBerthPixelOffset(49, 33, +4, -1);
    SetBerthAt(67, 33, L"0343");
    SetBerthPixelOffset(67, 33, -2, -1);
    SetBerthAt(67, 37, L"0342");
    SetBerthPixelOffset(67, 37, -2, +4);
    SetBerthAt(17, 44, L"B305");
    SetBerthPixelOffset(17, 44, -3, -4);
    SetBerthAt(23, 44, L"A305");
    SetBerthPixelOffset(23, 44, -1, -4);
    SetBerthAt(23, 49, L"1505");
    SetBerthPixelOffset(23, 49, -2, -16);
    SetBerthAt(23, 48, L"1501");
    SetBerthPixelOffset(23, 48, -2, +1);
    SetBerthAt(29, 44, L"0306");
    SetBerthPixelOffset(29, 44, -1, -4);
    SetBerthAt(29, 48, L"0332");
    SetBerthPixelOffset(29, 48, -1, +1);
    SetBerthAt(35, 44, L"0309");
    SetBerthPixelOffset(35, 44, +1, -4);
    SetBerthAt(35, 48, L"0307");
    SetBerthPixelOffset(35, 48, 01, +1);
    SetBerthAt(41, 44, L"0312");
    SetBerthPixelOffset(41, 44, +2, -4);
    SetBerthAt(41, 48, L"0311");
    SetBerthPixelOffset(41, 48, +2, +1);
}

struct AnsiCell {
    wchar_t ch;
    COLORREF fg;
    COLORREF bg;
    AnsiCell() : ch(L' '), fg(RGB(255, 255, 255)), bg(RGB(0, 0, 0)) {}
};

static const COLORREF ANSI16[] = {
RGB(0,0,0), RGB(128,0,0), RGB(0,128,0), RGB(128,128,0),
RGB(0,0,128), RGB(128,0,128), RGB(0,128,128), RGB(192,192,192),
RGB(128,128,128), RGB(255,0,0), RGB(0,255,0), RGB(255,255,0),
RGB(0,0,255), RGB(255,0,255), RGB(0,255,255), RGB(255,255,255)
};

struct AnsiGraphic {
    std::vector<std::vector<AnsiCell>> cells;
    int width = 0;
    int height = 0;
};

HFONT g_hMonoFont = nullptr;
int g_charW = 8;
int g_charH = 16;
AnsiGraphic g_mapGraphic;
bool g_haveMapGraphic = false;
int g_mapAnchorCol = 0;
int g_mapAnchorRow = 0;

// ✅ OPTIMIZED: Only invalidate affected berth rectangle
void SetBerthContent(int idx, const std::wstring& content)
{
    if (idx < 0) return;

    if ((int)berthContents.size() != gridCols * gridRows) berthContents.assign(gridCols * gridRows, L"");
    if (idx >= (int)berthContents.size()) return;

    berthContents[idx] = content;

    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (!hw) {
       // Request full erase + repaint if we don't have a valid window
         InvalidateRect(nullptr, nullptr, TRUE);
         return;
     }
 
         // Only redraw the affected berth rectangle and ensure the background is erased
    RECT rc = GetBerthPaintRect(hw, idx);
    if (rc.left < rc.right && rc.top < rc.bottom) {
        RedrawWindow(hw, &rc, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
    } else {
     // Fallback to full repaint if the computed rect is degenerate
         RedrawWindow(hw, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
    }
}

HFONT CreateMonoFont(int pixelHeight)
{
    LOGFONT lf = {};
    lf.lfHeight = -pixelHeight;
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfPitchAndFamily = FIXED_PITCH | FF_DONTCARE;

    wcscpy_s(lf.lfFaceName, L"Inconsolata");

    HFONT hFont = CreateFontIndirectW(&lf);

    HDC hdc = GetDC(nullptr);
    if (hdc) {
        HFONT hOld = (HFONT)SelectObject(hdc, hFont);
        TEXTMETRIC tm;
        if (GetTextMetrics(hdc, &tm)) {
            g_charW = tm.tmAveCharWidth;
            g_charH = tm.tmHeight;
        }
        SelectObject(hdc, hOld);
        ReleaseDC(nullptr, hdc);
    }

    return hFont;
}

static bool GetBerthPaintRectByIndex(HWND hWnd, int idx, RECT* outRc)
{
    if (!outRc) return false;
    if (idx < 0 || idx >= (int)berthNames.size()) return false;
    if (berthNames[idx].empty()) return false;

    int row = idx / gridCols;
    int col = idx % gridCols;

    POINT origin = GetCellOrigin(hWnd, col, row);
    POINT pOffset = { 0,0 };
    if (idx < (int)berthPixelOffsets.size()) pOffset = berthPixelOffsets[idx];
    origin.x += pOffset.x;
    origin.y += pOffset.y;

    const std::wstring& content =
        (idx < (int)berthContents.size()) ? berthContents[idx] : std::wstring();
    if (content.empty()) return false;

    HDC hdc = GetDC(hWnd);
    if (!hdc) return false;

    if (!g_hMonoFont) g_hMonoFont = CreateMonoFont(g_charH ? g_charH : 16);
    HFONT hOldFont = (HFONT)SelectObject(hdc, g_hMonoFont);

    const int extraSpacing = 5;
    const int safetyPad = 2;
    const int rowHeightPx = (g_charH > 0) ? g_charH : 16;

    int len = (int)content.size();
    SIZE textSz = { 0,0 };
    GetTextExtentPoint32W(hdc, content.c_str(), len, &textSz);

    int effectiveWidth = textSz.cx;
    if (len > 1) effectiveWidth += extraSpacing * (len - 1);

    int tx = origin.x + 4;
    int ty = origin.y + (rowHeightPx - textSz.cy) / 2;

    RECT clientRc;
    GetClientRect(hWnd, &clientRc);

    RECT rcBg = {
        tx - 2 - safetyPad,
        ty - 1,
        tx + effectiveWidth + safetyPad,
        ty + textSz.cy + 1
    };

    if (rcBg.left < clientRc.left) rcBg.left = clientRc.left;
    if (rcBg.top < clientRc.top) rcBg.top = clientRc.top;
    if (rcBg.right > clientRc.right) rcBg.right = clientRc.right;
    if (rcBg.bottom > clientRc.bottom) rcBg.bottom = clientRc.bottom;

    *outRc = rcBg;

    SelectObject(hdc, hOldFont);
    ReleaseDC(hWnd, hdc);
    return true;
}

static bool ComputeDesiredOuterWindowSize(HWND hwnd, int& outerW, int& outerH)
{
    if (!hwnd) return false;

    int desiredClientW = 1280;
    int desiredClientH = 1024;

    DWORD style = (DWORD)GetWindowLongPtr(hwnd, GWL_STYLE);
    DWORD exStyle = (DWORD)GetWindowLongPtr(hwnd, GWL_EXSTYLE);
    RECT rc = { 0, 0, desiredClientW, desiredClientH };
    if (!AdjustWindowRectEx(&rc, style, FALSE, exStyle)) {
        outerW = desiredClientW;
        outerH = desiredClientH;
        return true;
    }

    outerW = rc.right - rc.left;
    outerH = rc.bottom - rc.top;
    return true;
}

void EnforceFixedWindowSize(HWND hwnd)
{
    if (!hwnd) return;

    int outerW = 0, outerH = 0;
    if (!ComputeDesiredOuterWindowSize(hwnd, outerW, outerH)) return;

    DWORD style = (DWORD)GetWindowLongPtr(hwnd, GWL_STYLE);
    DWORD newStyle = style & ~(WS_THICKFRAME | WS_MAXIMIZEBOX);
    SetWindowLongPtr(hwnd, GWL_STYLE, (LONG_PTR)newStyle);

    RECT cur;
    GetWindowRect(hwnd, &cur);
    SetWindowPos(hwnd, nullptr, cur.left, cur.top, outerW, outerH,
        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);

    SetWindowPos(hwnd, nullptr, cur.left, cur.top, outerW, outerH,
        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

void HandleGetMinMaxInfo(LPMINMAXINFO pInfo)
{
    if (!pInfo) return;
    HWND hwnd = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (!hwnd) return;

    int outerW = 0, outerH = 0;
    if (!ComputeDesiredOuterWindowSize(hwnd, outerW, outerH)) return;

    pInfo->ptMinTrackSize.x = outerW;
    pInfo->ptMinTrackSize.y = outerH;
    pInfo->ptMaxTrackSize.x = outerW;
    pInfo->ptMaxTrackSize.y = outerH;
}

POINT GetCellOrigin(HWND hWnd, int col, int row)
{
    int editWidth = 0;
    RECT rc = { 0 };
    int clientW = 0;
    int clientH = 0;
    if (hWnd && GetClientRect(hWnd, &rc)) { clientW = rc.right - rc.left; clientH = rc.bottom - rc.top; }
    int rightPanelWidth = std::max<int>(350, clientW - editWidth);

    int mapPixelWidth = (g_mapGraphic.width > 0 && g_charW > 0) ? (g_mapGraphic.width * g_charW) : rightPanelWidth;

    int colWidth = (g_charW > 0) ? g_charW : std::max<int>(mapPixelWidth / gridCols, 1);
    int rowHeight = (g_charH > 0) ? g_charH : std::max<int>(g_charH + 8, 1);

    POINT p = { editWidth + col * colWidth, row * rowHeight };
    return p;
}

static RECT GetBerthPaintRect(HWND hw, int idx)
{
    RECT rc = { 0,0,0,0 };
    if (idx < 0 || idx >= gridCols * gridRows) return rc;
    if (!hw) hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (!hw) return rc;

    int row = idx / gridCols;
    int col = idx % gridCols;

    POINT origin = GetCellOrigin(hw, col, row);
    if (idx >= 0 && idx < (int)berthPixelOffsets.size()) {
        origin.x += berthPixelOffsets[idx].x;
        origin.y += berthPixelOffsets[idx].y;
    }

    std::wstring content = (idx < (int)berthContents.size()) ? berthContents[idx] : std::wstring();

    const int rowHeightPx = (g_charH > 0) ? g_charH : 16;
    const int textHeightFallback = (g_charH > 0) ? g_charH : 16;

    if (content.empty()) {
        int w = (g_charW > 0) ? g_charW * 4 : 32;
        int h = textHeightFallback;
        rc.left = origin.x - 4;
        rc.top = origin.y - 4;
        rc.right = origin.x + w + 8;
        rc.bottom = origin.y + h + 4;
        return rc;
    }

    const int extraSpacing = 5;
    const int safetyPad = 2;

    HDC hdc = GetDC(hw);
    if (!hdc) {
        int w = (g_charW > 0) ? g_charW * (int)content.size() : 8 * (int)content.size();
        int h = textHeightFallback;
        rc.left = origin.x - 4;
        rc.top = origin.y - 4;
        rc.right = origin.x + w + 8;
        rc.bottom = origin.y + h + 4;
        return rc;
    }

    HFONT hFontToUse = g_hMonoFont ? g_hMonoFont : (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HFONT hOld = (HFONT)SelectObject(hdc, hFontToUse);

    SIZE textSz = { 0, 0 };
    GetTextExtentPoint32W(hdc, content.c_str(), (int)content.size(), &textSz);

    int len = (int)content.size();
    int effectiveWidth = textSz.cx;
    if (len > 1) effectiveWidth += extraSpacing * (len - 1);

    SelectObject(hdc, hOld);
    ReleaseDC(hw, hdc);

    int textHeight = textHeightFallback;
    int tx = origin.x + 4;
    int ty = origin.y + (rowHeightPx - textHeight) / 2;

    rc.left = tx - 2 - safetyPad;
    rc.top = ty - 1;
    rc.right = tx + effectiveWidth + safetyPad;
    rc.bottom = ty + textHeight + 1;

    RECT clientRc;
    if (GetClientRect(hw, &clientRc)) {
        if (rc.right > clientRc.right) rc.right = clientRc.right;
        if (rc.left < clientRc.left) rc.left = clientRc.left;
        if (rc.top < clientRc.top) rc.top = clientRc.top;
        if (rc.bottom > clientRc.bottom) rc.bottom = clientRc.bottom;
    }

    return rc;
}

// ✅ OPTIMIZED: Only redraw berths in the invalid region
void DrawBackgroundAndBerthOverlay(HWND hWnd, HDC hdc)
{
    if (!hWnd || !hdc) return;

    if ((int)berthNames.size() != gridCols * gridRows) berthNames.assign(gridCols * gridRows, L"");
    if ((int)berthContents.size() != gridCols * gridRows) berthContents.assign(gridCols * gridRows, L"");
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });

    if (!g_hMonoFont)
        g_hMonoFont = CreateMonoFont(g_charH ? g_charH : 16);

    HFONT hOldFont = (HFONT)SelectObject(hdc, g_hMonoFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, berthTextColor);

    const int rowHeightPx = (g_charH > 0) ? g_charH : 16;
    const int extraSpacing = 5;
    const int safetyPad = 2;

    HBRUSH hBlack = CreateSolidBrush(RGB(0, 0, 0));
    HBRUSH hWhite = CreateSolidBrush(RGB(255, 255, 255));

    RECT clientRc;
    GetClientRect(hWnd, &clientRc);

    // ✅ Get the invalid region from the HDC
    RECT clipRc;
    GetClipBox(hdc, &clipRc);

    for (int row = 0; row < gridRows; ++row)
    {
        for (int col = 0; col < gridCols; ++col)
        {
            int idx = row * gridCols + col;
            if (idx < 0 || idx >= (int)berthNames.size()) continue;
            if (berthNames[idx].empty()) continue;

            const std::wstring& content =
                (idx < (int)berthContents.size()) ? berthContents[idx] : std::wstring();
            if (content.empty()) continue;

            // ✅ Skip berths completely outside the clip region
            RECT berthRect = GetBerthPaintRect(hWnd, idx);
            RECT intersectRc;
            if (!IntersectRect(&intersectRc, &berthRect, &clipRc)) continue;

            POINT origin = GetCellOrigin(hWnd, col, row);
            POINT pOffset = { 0,0 };
            if (idx < (int)berthPixelOffsets.size()) pOffset = berthPixelOffsets[idx];
            origin.x += pOffset.x;
            origin.y += pOffset.y;

            int len = (int)content.size();
            if (len <= 0) continue;

            int oldExtra = SetTextCharacterExtra(hdc, extraSpacing);

            SIZE textSz = { 0,0 };
            GetTextExtentPoint32W(hdc, content.c_str(), len, &textSz);

            int effectiveWidth = textSz.cx;
            if (len > 1) effectiveWidth += extraSpacing * (len - 1);

            int tx = origin.x + 4;
            int ty = origin.y + (rowHeightPx - textSz.cy) / 2;

            RECT rcBg = {
                tx - 2 - safetyPad,
                ty - 1,
                tx + effectiveWidth + safetyPad,
                ty + textSz.cy + 1
            };

            if (rcBg.left < clientRc.left) rcBg.left = clientRc.left;
            if (rcBg.top < clientRc.top) rcBg.top = clientRc.top;
            if (rcBg.right > clientRc.right) rcBg.right = clientRc.right;
            if (rcBg.bottom > clientRc.bottom) rcBg.bottom = clientRc.bottom;

            bool is0311 = (berthNames[idx] == L"0311");

            FillRect(hdc, &rcBg, hBlack);

            bool hideText = (is0311 && g_flash0311 && !g_flashVisible);
            if (hideText)
            {
                SetTextCharacterExtra(hdc, oldExtra);
                continue;
            }

            int availableRight = clientRc.right - (tx - safetyPad);
            if (effectiveWidth + safetyPad * 2 > availableRight)
            {
                int overflow = (effectiveWidth + safetyPad * 2) - availableRight;
                int newTx = tx - overflow;

                if (newTx >= clientRc.left + safetyPad + 2)
                {
                    tx = newTx;
                }
                else
                {
                    int maxReducePerGap =
                        (len > 1) ? (int)std::ceil((double)overflow / (len - 1)) : 0;
                    int newExtra = std::max(0, extraSpacing - maxReducePerGap);

                    effectiveWidth = textSz.cx;
                    if (len > 1) effectiveWidth += newExtra * (len - 1);

                    rcBg.left = tx - 2 - safetyPad;
                    rcBg.right = tx + effectiveWidth + safetyPad;

                    if (rcBg.right > clientRc.right) rcBg.right = clientRc.right;
                    if (rcBg.left < clientRc.left) rcBg.left = clientRc.left;

                    FillRect(hdc, &rcBg, hBlack);
                    SetTextCharacterExtra(hdc, newExtra);
                }
            }

            TextOutW(hdc, tx, ty, content.c_str(), len);

            SetTextCharacterExtra(hdc, oldExtra);
        }
    }

    DeleteObject(hBlack);
    DeleteObject(hWhite);
    SelectObject(hdc, hOldFont);
}

// ✅ OPTIMIZED: Only invalidate affected berth
void SetBerthAt(int col, int row, const std::wstring& name)
{
    if (col < 0 || col >= gridCols || row < 0 || row >= gridRows) return;
    int idx = row * gridCols + col;
    if (idx < 0) return;

    if ((int)berthNames.size() != gridCols * gridRows)
        berthNames.assign(gridCols * gridRows, L"");

    berthNames[idx] = name;

    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (hw) {
        RECT rc = GetBerthPaintRect(hw, idx);
        if (rc.left < rc.right && rc.top < rc.bottom) {
            RedrawWindow(hw, &rc, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
        } else {
            RedrawWindow(hw, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
        }
    }
}

void SetBerthAtIndex(int idx, const std::wstring& name)
{
    if (idx < 0 || idx >= gridCols * gridRows) return;
    int col = idx % gridCols;
    int row = idx / gridCols;
    SetBerthAt(col, row, name);
}

COLORREF statusColor = RGB(192, 0, 0);

ATOM MyRegisterClass(HINSTANCE hInstance);
BOOL InitInstance(HINSTANCE, int);
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

bool OpenSerialPort();
DWORD WINAPI SerialReaderThread(LPVOID lpParam);

void HandleBerthMessage(const std::string& type, const std::string& payload);

void LoadHeadcodes(const std::string& filename);
void LoadHeadcodesListSingle(const std::string& filename);
bool SaveHeadcodesListSingle(const std::string& filename);
void HandleRBerth(const std::wstring& rBerth, const std::string& headcode);
DWORD WINAPI RBerthWatcherThread(LPVOID lpParam);

void SendCQ();
void SendCT();
void SendCX();

const char ACK = 0x06;
const char NAK = 0x15;
const char SOH = 0x01;
const char STX = 0x02;
const char ETX = 0x03;

const std::string SRC = "LGFU";
const std::string DST = "LGTD";

enum LinkState { STATE_CQ, STATE_CT };
LinkState currentState = STATE_CQ;
int ackCount = 0;
int failCount = 0;
int cqRepeat = 0;
int ctRepeat = 0;

ULONGLONG lastCTSent = 0;
bool awaitingCTAck = false;

std::unordered_map<std::string, std::string> headcodeMap;

unsigned char CalculateSendBCC(const std::string& data) {
    unsigned char bcc = 0;
    for (size_t i = 1; i < data.size(); ++i) {
        bcc ^= static_cast<unsigned char>(data[i]);
    }
    return bcc;
}

bool ValidateMessage(const std::string& raw) {
    if (raw.size() < 5) return false;
    size_t stxPos = raw.find(STX);
    size_t etxPos = raw.find(ETX);
    if (etxPos == std::string::npos || etxPos + 1 >= raw.size()) return false;

    unsigned char calcBcc = 0;
    if (!raw.empty() && raw[0] == SOH) {
        for (size_t i = 1; i <= etxPos; ++i) calcBcc ^= (unsigned char)raw[i];
    }
    else if (stxPos != std::string::npos) {
        for (size_t i = stxPos + 1; i <= etxPos; ++i) calcBcc ^= (unsigned char)raw[i];
    }
    unsigned char recvBcc = (unsigned char)raw[etxPos + 1];
    return calcBcc == recvBcc;
}

std::string BuildMessagePS9(const std::string& classificationText, unsigned char repeatAscii) {
    std::string msg;
    msg.push_back(STX);
    msg.push_back((char)repeatAscii);
    msg += classificationText;
    msg.push_back(ETX);
    unsigned char bcc = CalculateSendBCC(msg);
    msg.push_back((char)bcc);
    return msg;
}

void SendCQ() {
    cqRepeat = 0;
    std::string cqText = "CQTHE QUICK BROWN FOX JUMPS OVER THE LAZY DOGS TAIL 0123456789";
    std::string msg = BuildMessagePS9(cqText, (unsigned char)('0' + cqRepeat));
    DWORD written;
    if (hSerial != INVALID_HANDLE_VALUE) WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
}

void SendCT() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[8];
    sprintf_s(buf, "%02d%02d", st.wHour, st.wMinute);
    std::string ctText = "CT" + std::string(buf);
    std::string msg = BuildMessagePS9(ctText, (unsigned char)('0' + ctRepeat));
    DWORD written;
    if (hSerial != INVALID_HANDLE_VALUE) WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
    lastCTSent = GetTickCount64();
    awaitingCTAck = true;
}

void SendCX() {
    std::string msg;
    msg.push_back(STX);
    msg.push_back('0' + ctRepeat);
    msg += "CXTRVC";
    msg.push_back(ETX);
    unsigned char bcc = 0;
    for (size_t i = 1; i < msg.size(); ++i) bcc ^= (unsigned char)msg[i];
    msg.push_back(bcc);
    DWORD written;
    if (hSerial != INVALID_HANDLE_VALUE) WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
}

void SendCC(const std::string& headcode, const std::wstring& berth) {
    std::string payload = "CC";
    payload += std::string(berth.begin(), berth.end());
    payload += headcode;
    std::string msg = BuildMessagePS9(payload, (unsigned char)('0' + ctRepeat));
    DWORD written;
    if (hSerial != INVALID_HANDLE_VALUE) WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
}

void SendCB(const std::wstring& berth) {
    std::string payload = "CB";
    payload += std::string(berth.begin(), berth.end());
    std::string msg = BuildMessagePS9(payload, (unsigned char)('0' + ctRepeat));
    DWORD written;
    if (hSerial != INVALID_HANDLE_VALUE) WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
}

static void AutoMergeA305B305()
{
    int idxA = -1;
    int idxB = -1;

    for (size_t i = 0; i < berthNames.size(); ++i)
    {
        if (berthNames[i] == L"A305") idxA = (int)i;
        if (berthNames[i] == L"B305") idxB = (int)i;
    }

    if (idxA < 0 || idxB < 0)
        return;

    const std::wstring& a = berthContents[idxA];
    const std::wstring& b = berthContents[idxB];

    if (a.empty() && !b.empty())
    {
        SetBerthContent(idxA, b);
        SetBerthContent(idxB, L"");
    }
}

// SerialReaderThread now posts payloads to UI thread for processing
DWORD WINAPI SerialReaderThread(LPVOID lpParam) {
    HWND hWnd = (HWND)lpParam;
    AppendLog("SerialReaderThread: start");
    unsigned char buffer[512];
    DWORD bytesRead = 0;

    std::string frameBuffer;

    while (true) {
        if (!ReadFile(hSerial, buffer, sizeof(buffer), &bytesRead, nullptr)) {
            Sleep(50);
            bytesRead = 0;
        }

        if (bytesRead > 0) {
            for (DWORD i = 0; i < bytesRead; ++i) {
                unsigned char c = buffer[i];

                if (c == ACK) {
                    if (currentState == STATE_CQ) {
                        ackCount++;
                        if (ackCount >= 5) {
                            currentState = STATE_CT;
                            ackCount = 0;
                            cqRepeat = 0;
                            // marshal status update
                            if (g_hMainWnd && IsWindow(g_hMainWnd))
                                PostMessage(g_hMainWnd, WM_USER_SET_STATUS, (WPARAM)1, 0);
                            SendCX();
                        }
                        else {
                            SendCQ();
                        }
                    }
                    else if (currentState == STATE_CT) {
                        failCount = 0;
                        ctRepeat = 0;
                        awaitingCTAck = false;
                    }
                    continue;
                }

                if (c == NAK) {
                    if (currentState == STATE_CT) {
                        failCount++;
                        ctRepeat++;
                        awaitingCTAck = false;

                        if (ctRepeat <= 2 && failCount < 3) {
                            SendCT();
                        }
                        else {
                            currentState = STATE_CQ;
                            failCount = 0;
                            ctRepeat = 0;
                            awaitingCTAck = false;
                            if (g_hMainWnd && IsWindow(g_hMainWnd))
                                PostMessage(g_hMainWnd, WM_USER_SET_STATUS, (WPARAM)0, 0);
                            SendCQ();
                        }
                    }
                    continue;
                }

                frameBuffer.push_back((char)c);

                if (c == ETX && i + 1 < bytesRead) {
                    frameBuffer.push_back((char)buffer[i + 1]);
                    std::string raw = frameBuffer;
                    frameBuffer.clear();
                    i++;

                    DWORD bytesWritten;
                    if (ValidateMessage(raw)) {
                        size_t stxPos = raw.find(STX);
                        size_t etxPos = raw.find(ETX);
                        if (stxPos != std::string::npos && etxPos != std::string::npos) {
                            std::string payload = raw.substr(stxPos + 2, etxPos - (stxPos + 2));
                            if (payload.size() >= 2) {
                                std::string type = payload.substr(0, 2);
                                if (type == "CA" || type == "CB" || type == "CC") {
                                    // marshal berth payload to UI thread
                                    if (g_hMainWnd && IsWindow(g_hMainWnd)) {
                                        BerthPayload* bp = new BerthPayload();
                                        bp->type = type;
                                        bp->payload = payload;
                                        PostMessage(g_hMainWnd, WM_USER_BERTH_PAYLOAD, 0, (LPARAM)bp);
                                    }
                                    else {
                                        HandleBerthMessage(type, payload);
                                    }
                                }
                                if (type == "CT" && currentState == STATE_CT) {
                                    failCount = 0;
                                    ctRepeat = 0;
                                    awaitingCTAck = false;
                                }
                            }
                        }
                        WriteFile(hSerial, &ACK, 1, &bytesWritten, nullptr);
                    }
                    else {
                        WriteFile(hSerial, &NAK, 1, &bytesWritten, nullptr);
                        if (currentState == STATE_CT) {
                            failCount++;
                            ctRepeat++;
                            awaitingCTAck = false;

                            if (ctRepeat <= 2 && failCount < 3) {
                                SendCT();
                            }
                            else {
                                currentState = STATE_CQ;
                                failCount = 0;
                                ctRepeat = 0;
                                awaitingCTAck = false;
                                if (g_hMainWnd && IsWindow(g_hMainWnd))
                                    PostMessage(g_hMainWnd, WM_USER_SET_STATUS, (WPARAM)0, 0);
                                SendCQ();
                            }
                        }
                    }
                }
            }
        }

        if (currentState == STATE_CT && awaitingCTAck) {
            ULONGLONG now = GetTickCount64();
            if (lastCTSent != 0 && now - lastCTSent > 2000) {
                failCount++;
                ctRepeat++;
                awaitingCTAck = false;

                if (ctRepeat <= 2 && failCount < 3) {
                    SendCT();
                }
                else {
                    currentState = STATE_CQ;
                    failCount = 0;
                    ctRepeat = 0;
                    awaitingCTAck = false;
                    if (g_hMainWnd && IsWindow(g_hMainWnd))
                        PostMessage(g_hMainWnd, WM_USER_SET_STATUS, (WPARAM)0, 0);
                    SendCQ();
                }
            }
        }

        Sleep(10);
    }

    AppendLog("SerialReaderThread: exit");
    return 0;
}
void HandleBerthMessage(const std::string& type, const std::string& payload)
{
    if (type == "CA")
    {
        if (payload.size() < 10) return;

        std::string fromBerth = payload.substr(2, 4);
        std::string toBerth = payload.substr(6, 4);
        std::string content = (payload.size() > 10) ? payload.substr(10, 4) : std::string();

        std::wstring wFrom = NormalizeBerth(std::wstring(fromBerth.begin(), fromBerth.end()));
        std::wstring wTo = NormalizeBerth(std::wstring(toBerth.begin(), toBerth.end()));
        std::wstring wContent(content.begin(), content.end());

        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wFrom)
            {
                SetBerthContent((int)i, L"");
                break;
            }
        }

        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wTo)
            {
                SetBerthContent((int)i, wContent);
                break;
            }
        }
        AutoMergeA305B305();

        if (wTo == L"0311" && !wContent.empty())
        {
            PostMessage(g_hMainWnd, WM_APP + 200, 0, 0);
        }

        return;
    }
    else if (type == "CC")
    {
        if (payload.size() < 6) return;

        std::string berth = payload.substr(2, 4);
        std::string content = (payload.size() > 6) ? payload.substr(6, 4) : std::string();

        std::wstring wBerth = NormalizeBerth(std::wstring(berth.begin(), berth.end()));
        std::wstring wContent(content.begin(), content.end());

        auto Normalize = [](const std::wstring& s) -> std::wstring {
            size_t a = 0;
            while (a < s.size() && iswspace(s[a])) ++a;
            size_t b = s.size();
            while (b > a && iswspace(s[b - 1])) --b;
            return s.substr(a, b - a);
            };

        int foundIdx = -1;
        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wBerth)
            {
                foundIdx = (int)i;
                break;
            }
        }

        if (foundIdx < 0) return;

        if ((int)berthContents.size() <= foundIdx)
            berthContents.resize(foundIdx + 1, L"");

        std::wstring normIncoming = Normalize(wContent);
        std::wstring normCurrent = Normalize(berthContents[foundIdx]);

        if (normIncoming == normCurrent)
            return;

        SetBerthContent(foundIdx, wContent);
        AutoMergeA305B305();

        return;
    }
    else if (type == "CB")
    {
        if (payload.size() < 6) return;

        std::string berth = payload.substr(2, 4);

        std::wstring wBerth = NormalizeBerth(std::wstring(berth.begin(), berth.end()));

        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wBerth)
            {
                SetBerthContent((int)i, L"");
                AutoMergeA305B305();
                break;
            }
        }

        return;
    }
}

void LoadHeadcodes(const std::string& filename) {
    headcodeMap.clear();
    std::ifstream file(filename);
    std::string line;
    while (std::getline(file, line)) {
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string from = line.substr(0, colon);
            std::string to = line.substr(colon + 1);
            headcodeMap[from] = to;
        }
    }
}

// ✅ OPTIMIZED: Immediate feedback on Enter key press
LRESULT CALLBACK EditEnterSubclassProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData)
{
    switch (uMsg) {

    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS;

    case WM_KEYDOWN:

        if (wParam == VK_F1 || wParam == VK_F2)
        {
            HWND hParent = GetParent(hwnd);
            if (hParent)
                SendMessage(hParent, WM_KEYDOWN, wParam, lParam);

            return 0;
        }

        if (wParam == VK_RETURN) {

            HWND hParent = GetParent(hwnd);
            if (!hParent || !IsWindow(hParent))
                return 0;

            HWND hBerth = GetDlgItem(hParent, IDC_BERTH_EDIT);
            HWND hDesc = GetDlgItem(hParent, IDC_DESC_EDIT);

            if (!hBerth || !hDesc)
                return 0;

            wchar_t berthBuf[16] = {};
            wchar_t descBuf[16] = {};

            GetWindowTextW(hBerth, berthBuf, _countof(berthBuf));
            GetWindowTextW(hDesc, descBuf, _countof(descBuf));

            std::wstring berthStr = berthBuf;
            std::wstring descStr = descBuf;

            while (!berthStr.empty() && iswspace(berthStr.back())) berthStr.pop_back();
            while (!descStr.empty() && iswspace(descStr.back()))  descStr.pop_back();

            // CASE A: Cancel (CB)
            if (hwnd == hDesc && berthStr.size() == 4 && descStr.empty())
            {
                int foundIdx = -1;
                for (size_t i = 0; i < berthNames.size(); ++i) {
                    if (!berthNames[i].empty() && berthNames[i] == berthStr) {
                        foundIdx = (int)i;
                        break;
                    }
                }

                if (foundIdx >= 0) {
                    // ✅ CLEAR FIELDS IMMEDIATELY (before serial send)
                    SetWindowTextW(hBerth, L"");
                    SetWindowTextW(hDesc, L"");

                    // ✅ Invalidate both edit fields to show clearing immediately
                    InvalidateRect(hBerth, nullptr, TRUE);
                    InvalidateRect(hDesc, nullptr, FALSE);
                    UpdateWindow(hBerth);
                    UpdateWindow(hDesc);

                    // Update model
                    SetBerthContent(foundIdx, L"");

                    // Send serial command
                    SendCB(berthStr);
                }
                else
                {
                    // Clear fields anyway
                    SetWindowTextW(hBerth, L"");
                    SetWindowTextW(hDesc, L"");
                }

                SetFocus(hBerth);
                SendMessageW(hBerth, EM_SETSEL, -1, -1);
                return 0;
            }

            // CASE B: Interpose (CC)
            if (hwnd == hDesc && berthStr.size() == 4 && descStr.size() == 4)
            {
                int foundIdx = -1;
                for (size_t i = 0; i < berthNames.size(); ++i) {
                    if (!berthNames[i].empty() && berthNames[i] == berthStr) {
                        foundIdx = (int)i;
                        break;
                    }
                }

                if (foundIdx >= 0) {
                    // ✅ Update model IMMEDIATELY
                    SetBerthContent(foundIdx, descStr);
                }

                // ✅ CLEAR FIELDS IMMEDIATELY (before serial send)
                SetWindowTextW(hBerth, L"");
                SetWindowTextW(hDesc, L"");

                // ✅ Invalidate both edit fields to show clearing immediately
                InvalidateRect(hBerth, nullptr, TRUE);
                InvalidateRect(hDesc, nullptr, FALSE);
                UpdateWindow(hBerth);
                UpdateWindow(hDesc);

                if (foundIdx >= 0) {
                    std::string aDesc(descStr.begin(), descStr.end());
                    std::wstring wBerthW = berthStr;
                    SendCC(aDesc, wBerthW);
                }

                SetFocus(hBerth);
                SendMessageW(hBerth, EM_SETSEL, -1, -1);
                return 0;
            }

            return 0;
        }
        break;

    case WM_CHAR:
        if (wParam == L'\r' || wParam == VK_RETURN)
            return 0;
        break;

    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, EditEnterSubclassProc, uIdSubclass);
        break;
    }

    return DefSubclassProc(hwnd, uMsg, wParam, lParam);
}

ATOM MyRegisterClass(HINSTANCE hInstance) {
    WNDCLASSEXW wcex = {};
    wcex.cbSize = sizeof(WNDCLASSEX);
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wcex.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcex.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wcex.lpszClassName = szWindowClass;
    wcex.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);
    return RegisterClassExW(&wcex);
}

BOOL InitInstance(HINSTANCE hInstance, int nCmdShow) {
    AppendLog("InitInstance: start");

    // ------------------------------------------------------------
    //  MACHINE LICENCE CHECK (DPAPI + HASH)
    // ------------------------------------------------------------
    if (!CheckMachineLock())
        return FALSE;   // stop startup immediately
    hInst = hInstance;

    Gdiplus::GdiplusStartupInput gdiplusStartupInput;
    if (Gdiplus::GdiplusStartup(&g_gdiplusToken, &gdiplusStartupInput, nullptr) == Gdiplus::Ok) {
        AppendLog("InitInstance: Gdiplus startup ok");
        g_mapBitmap = Gdiplus::Bitmap::FromFile(L"MA01.png");
        if (g_mapBitmap && g_mapBitmap->GetLastStatus() == Gdiplus::Ok) {
            g_havePngBackground = true;
            AppendLog("InitInstance: loaded MA01.png");
        }
        else {
            if (g_mapBitmap) { delete g_mapBitmap; g_mapBitmap = nullptr; }
            g_havePngBackground = false;
            AppendLog("InitInstance: failed to load MA01.png");
        }
    }

    int desiredMonoPx = 22;
    if (g_hMonoFont) { DeleteObject(g_hMonoFont); g_hMonoFont = nullptr; }
    g_hMonoFont = CreateMonoFont(desiredMonoPx);

    {
        HDC hdcScreen = GetDC(nullptr);
        HFONT hOld = (HFONT)SelectObject(hdcScreen, g_hMonoFont);
        SIZE s = { 0, 0 };
        GetTextExtentPoint32W(hdcScreen, L"0", 1, &s);
        g_charW = s.cx;
        g_charH = s.cy;
        SelectObject(hdcScreen, hOld);
        ReleaseDC(nullptr, hdcScreen);
    }

    int desiredClientW = 1280;
    int desiredClientH = 1024;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    int winX = CW_USEDEFAULT;
    int winY = CW_USEDEFAULT;
    int winW = 0;
    int winH = 0;

    if (g_fullscreen) {
        style = WS_POPUP;
        winX = 0;
        winY = 0;
        winW = GetSystemMetrics(SM_CXSCREEN);
        winH = GetSystemMetrics(SM_CYSCREEN);
    }
    else {
        DWORD exStyle = 0;
        RECT rc = { 0, 0, desiredClientW, desiredClientH };
        AdjustWindowRectEx(&rc, style, FALSE, exStyle);
        winW = rc.right - rc.left;
        winH = rc.bottom - rc.top;
    }

    HWND hWnd = CreateWindowW(szWindowClass,
        L"Hebden Bridge O.C.U - v1.34 - © DB Systems 2026",
        style, winX, winY, winW, winH,
        nullptr, nullptr, hInstance, nullptr);
    if (!hWnd) return FALSE;

    AppendLog("InitInstance: CreateWindowW succeeded");

    g_hMainWnd = hWnd;
    if (!g_fullscreen) {
        EnforceFixedWindowSize(g_hMainWnd);
    }

    hBlackBrush = CreateSolidBrush(RGB(0, 0, 0));

    g_hMainWnd = hWnd;

    PostMessage(g_hMainWnd, WM_APP + 1, 0, 0);

    if (!g_gdiplusToken) {
        Gdiplus::GdiplusStartupInput gdiplusStartupInput2;
        Gdiplus::GdiplusStartup(&g_gdiplusToken, &gdiplusStartupInput2, nullptr);
    }

    LoadEmbeddedFont();

    g_hMonoFont = CreateMonoFont(21);

    LoadPngBackgroundIfPresent();

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    AllowSetForegroundWindow(ASFW_ANY);

    SetForegroundWindow(hWnd);
    SetActiveWindow(hWnd);
    SetFocus(hWnd);

    if (hBerthEdit && IsWindow(hBerthEdit))
        SetFocus(hBerthEdit);

    if (g_fullscreen) {
        SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    }

    LoadPngBackgroundIfPresent();

    // ------------------------------------------------------------
    //  HIDE MOUSE CURSOR
    // ------------------------------------------------------------
    while (ShowCursor(FALSE) >= 0) {}
    SetCursor(NULL);

    int editWidth = 0;

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES | ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    hStatus = CreateWindowEx(
        0,
        STATUSCLASSNAME,
        nullptr,
        WS_CHILD | WS_VISIBLE | SBARS_TOOLTIPS | SBT_NOBORDERS,
        0, 0, 0, 0,
        hWnd,
        (HMENU)(INT_PTR)2,
        hInstance,
        nullptr);

    SendMessage(hStatus, SB_SIMPLE, TRUE, 0);
    SendMessage(hStatus, SB_SETBKCOLOR, 0, RGB(0, 0, 0));

    SetWindowSubclass(hStatus, StatusBarSubclassProc, 1, 0);

    SetStatusBarLink(false);

    int rightPanelX = editWidth + 10;
    int rightPanelY = 10;

    LOGFONT lf = { 0 };
    lf.lfHeight = 16;
    lf.lfWeight = FW_BOLD;
    wcscpy_s(lf.lfFaceName, L"Segoe UI");
    HFONT hBoldFont = CreateFontIndirect(&lf);

    std::vector<std::wstring> berths = {};

    int rightPanelWidth = 350;
    int colWidth = 0;
    int rowHeight = 0;

    int totalSlots = gridCols * gridRows;
    berthNames.assign(totalSlots, L"");

    berthNames.assign(gridCols * gridRows, L"");
    berthContents.assign(gridCols * gridRows, L"");
    g_hMainWnd = hWnd;

    {
        HDC hdc = GetDC(hWnd);
        HFONT hOld = (HFONT)SelectObject(hdc, hBoldFont);
        SIZE sz = { 0, 0 };
        GetTextExtentPoint32W(hdc, L"0000", 4, &sz);
        berthFieldWidth = sz.cx + 16;
        SelectObject(hdc, hOld);
        ReleaseDC(hWnd, hdc);
    }

    colWidth = (gridCols > 0) ? std::max(1, rightPanelWidth / gridCols) : 8;
    rowHeight = max(g_charH + 8, 24);

    for (int i = 0; i < totalSlots; ++i) {
        int col = i % gridCols;
        int row = i / gridCols;
        int x = editWidth + col * colWidth;
        int y = row * rowHeight;

        const wchar_t* labelText = L"";
        if ((size_t)i < berths.size()) {
            labelText = berths[i].c_str();
            berthNames[i] = berths[i];
        }
        else if (!berthNames[i].empty()) {
            labelText = berthNames[i].c_str();
        }
    }

    int manualX = rightPanelX + 10;
    int manualY = rightPanelY;

    int manualH = 20;
    int manualW = 100;

    hBerthEdit = CreateWindowExW(
        0,
        L"EDIT",
        nullptr,
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_UPPERCASE,
        manualX, manualY, manualW, manualH,
        hWnd,
        (HMENU)(INT_PTR)IDC_BERTH_EDIT,
        hInstance,
        nullptr);

    SetWindowPos(hBerthEdit, nullptr, 0, 0, 0, 0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);

    hDescEdit = CreateWindowExW(
        0,
        L"EDIT",
        nullptr,
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_UPPERCASE,
        manualX + manualW + 10, manualY, manualW, manualH,
        hWnd,
        (HMENU)(INT_PTR)IDC_DESC_EDIT,
        hInstance,
        nullptr);

    SetWindowPos(hDescEdit, nullptr, 0, 0, 0, 0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);

    SetWindowSubclass(hBerthEdit, EditCaretSubclassProc, 1, 0);
    SetWindowSubclass(hDescEdit, EditCaretSubclassProc, 1, 0);

    SetWindowSubclass(hBerthEdit, EditEnterSubclassProc, 2, 0);
    SetWindowSubclass(hDescEdit, EditEnterSubclassProc, 2, 0);

    HFONT hEditFont = CreateMonoFont(26);
    SendMessage(hBerthEdit, WM_SETFONT, (WPARAM)hEditFont, TRUE);
    SendMessage(hDescEdit, WM_SETFONT, (WPARAM)hEditFont, TRUE);

    SendMessageW(hDescEdit, EM_SETLIMITTEXT, (WPARAM)4, 0);

    {
        RECT rcClient;
        GetClientRect(hWnd, &rcClient);
        int clientW = rcClient.right - rcClient.left;
        int clientH = rcClient.bottom - rcClient.top;

        int editWidthLocal = 0;
        int marginBottom = 20;
        int manualW_local = 60;
        int manualH_local = 20;
        int spacing = 8;

        int manualX_init = editWidthLocal + 10;

        int statusH_init = GetStatusBarHeight(hStatus);
        int manualY_init = clientH - statusH_init - marginBottom - (manualH_local * 2) - spacing;
        if (manualY_init < 0) manualY_init = 0;

        if (hBerthEdit && IsWindow(hBerthEdit))
            MoveWindow(hBerthEdit, manualX_init, manualY_init, manualW_local, manualH_local, TRUE);

        if (hDescEdit && IsWindow(hDescEdit))
            MoveWindow(hDescEdit, manualX_init + manualW_local + spacing, manualY_init,
                manualW_local, manualH_local, TRUE);
    }

    if (OpenSerialPort()) {
        HANDLE hThread = CreateThread(nullptr, 0, SerialReaderThread, hWnd, 0, nullptr);
        if (hThread) CloseHandle(hThread);
        SetTimer(hWnd, 1, 30000, NULL);
    }

    berthNames.assign(gridCols * gridRows, L"");
    berthContents.assign(gridCols * gridRows, L"");

    HardcodeBerthPlacements();

    InvalidateRect(hWnd, nullptr, FALSE);
    UpdateWindow(hWnd);

    EnforceFixedWindowSize(hWnd);

    {
        RECT rcClient;
        GetClientRect(hWnd, &rcClient);
        SendMessage(hWnd, WM_SIZE, SIZE_RESTORED,
            MAKELPARAM(rcClient.right - rcClient.left, rcClient.bottom - rcClient.top));

        RedrawWindow(hWnd, nullptr, nullptr,
            RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ALLCHILDREN);
    }

    SetTimer(hWnd, 999, 100, NULL);

    AppendLog("InitInstance: complete");
    return TRUE;
}

LRESULT CALLBACK WndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    if ((GetAsyncKeyState(VK_F12) & 0x8000) &&
        (GetAsyncKeyState(VK_SHIFT) & 0x8000) &&
        (GetAsyncKeyState(VK_CONTROL) & 0x8000))
    {
        ExitProcess(0);
    }

    switch (message)
    {
    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS;

    case WM_MOUSEACTIVATE:
        return MA_ACTIVATE;

    case WM_ERASEBKGND:
     {
         // Paint the background for the erase DC (prevents stale pixels when uncovered)
         HDC hdc = (HDC)wParam;
         if (!hdc) return 0;
            
         RECT rc;
         // Use client rect for simplicity (safe and robust with remote viewers)
         GetClientRect(hWnd, &rc);
            
         if (g_havePngBackground && g_mapBitmap)
         {
             // Draw the PNG background into the erase DC
             Gdiplus::Graphics g(hdc);
             g.SetInterpolationMode(Gdiplus::InterpolationModeHighQuality);
             g.DrawImage(g_mapBitmap, 0, 0, rc.right - rc.left, rc.bottom - rc.top);
         }
         else
         {
             HBRUSH hbr = CreateSolidBrush(RGB(0, 0, 0));
             FillRect(hdc, &rc, hbr);
             DeleteObject(hbr);
         }
            
         // Tell Windows we've handled the background erase
         return 1;
     }

    case WM_ACTIVATE:
        if (wParam != WA_INACTIVE && !IsChild(hWnd, GetFocus()))
            SetFocus(hBerthEdit);
        break;

    case WM_APP + 1:
        if (hBerthEdit)
            SetFocus(hBerthEdit);
        return 0;
        
    case WM_SHOWWINDOW:
        // Force a full erase+paint when the window becomes visible. This helps with
        // remote-control viewers or overlays that can leave parts of the window stale.
         if (wParam) {
            InvalidateRect(hWnd, NULL, TRUE);
            UpdateWindow(hWnd);
            
        }
         break;

    case WM_CTLCOLORSTATIC:
        return (INT_PTR)hBlackBrush;

    case WM_APP + 200:
        Beep(1000, 1500);
        g_flash0311 = true;
        g_flashVisible = true;
        g_flashStart = GetTickCount64();
        SetTimer(hWnd, 200, 600, NULL);
        return 0;

    case WM_USER_SET_STATUS:
        SetStatusBarLink((wParam != 0));
        return 0;

    case WM_USER_BERTH_PAYLOAD:
    {
        BerthPayload* bp = reinterpret_cast<BerthPayload*>(lParam);
        if (bp) {
            HandleBerthMessage(bp->type, bp->payload);
            delete bp;
        }
        return 0;
    }

    case WM_TIMER:

        if (wParam == 1)
        {
            if (currentState == STATE_CQ)
            {
                if (ackCount == 0) SendCQ();
            }
            else if (currentState == STATE_CT)
            {
                if (!awaitingCTAck) SendCT();
            }
        }
        else if (wParam == 2)
        {
            if (currentState == STATE_CT) SendCT();
            KillTimer(hWnd, 2);
        }
        else if (wParam == 200 && g_flash0311)
        {
            ULONGLONG now = GetTickCount64();

            int idx0311 = -1;
            for (int i = 0; i < (int)berthNames.size(); ++i)
            {
                if (berthNames[i] == L"0311")
                {
                    idx0311 = i;
                    break;
                }
            }

            RECT rc0311 = { 0,0,0,0 };
            bool haveRect = (idx0311 >= 0) && GetBerthPaintRectByIndex(hWnd, idx0311, &rc0311);

            if (now - g_flashStart > 8000)
            {
                g_flash0311 = false;
                KillTimer(hWnd, 200);

                if (haveRect)
                    InvalidateRect(hWnd, &rc0311, FALSE);
                else
                    InvalidateRect(hWnd, nullptr, FALSE);
            }
            else
            {
                g_flashVisible = !g_flashVisible;

                if (haveRect)
                    InvalidateRect(hWnd, &rc0311, FALSE);
                else
                    InvalidateRect(hWnd, nullptr, FALSE);
            }
        }

        else if (wParam == 999)
        {
            HWND fg = GetForegroundWindow();

            if (fg != hWnd && fg != NULL)
            {
                DWORD fgThread = GetWindowThreadProcessId(fg, nullptr);
                DWORD thisThread = GetCurrentThreadId();

                AttachThreadInput(thisThread, fgThread, TRUE);

                INPUT inp = { 0 };
                inp.type = INPUT_MOUSE;
                inp.mi.dwFlags = MOUSEEVENTF_MOVE;
                SendInput(1, &inp, sizeof(INPUT));

                SetForegroundWindow(hWnd);
                SetActiveWindow(hWnd);
                SetFocus(hWnd);

                if (hBerthEdit && IsWindow(hBerthEdit))
                    SetFocus(hBerthEdit);

                AttachThreadInput(thisThread, fgThread, FALSE);
            }
        }

        break;

    case WM_SIZE:
    {
        int clientWidth = LOWORD(lParam);
        int clientHeight = HIWORD(lParam);

        if (hStatus) SendMessage(hStatus, WM_SIZE, 0, 0);

        if (hStatus && IsWindow(hStatus))
        {
            int parts[1] = { -1 };
            SendMessage(hStatus, SB_SETPARTS, 1, (LPARAM)parts);
            SendMessage(hStatus, SB_SETTEXT, 0, (LPARAM)L"");
        }

        if (gridCols <= 0 || gridRows <= 0)
            break;

        int statusH = GetStatusBarHeight(hStatus);
        int usableHeight = max(1, clientHeight - statusH);

        g_charW = max(1, clientWidth / gridCols);
        g_charH = max(1, usableHeight / gridRows);

        if (hBerthEdit && hDescEdit)
        {
            int manualW = 60;
            int manualH = 25;
            int spacing = 18;
            int marginBottom = 20;

            int manualX = 40;
            int manualY = clientHeight - statusH - marginBottom - manualH - 10;
            if (manualY < 0) manualY = 0;

            MoveWindow(hBerthEdit, manualX, manualY, manualW, manualH, TRUE);
            MoveWindow(hDescEdit, manualX + manualW + spacing, manualY, manualW, manualH, TRUE);
        }
    }
    break;

    case WM_KEYDOWN:
    {
        if (wParam == VK_F1)
        {
            if (hBerthEdit && IsWindow(hBerthEdit))
            {
                SetWindowTextW(hBerthEdit, L"A305");
                SetFocus(hDescEdit);

                int len = GetWindowTextLengthW(hBerthEdit);
                SendMessageW(hBerthEdit, EM_SETSEL, len, len);
            }
            return 0;
        }

        if (wParam == VK_F2)
        {
            if (hBerthEdit && IsWindow(hBerthEdit))
            {
                SetWindowTextW(hBerthEdit, L"B305");
                SetFocus(hDescEdit);

                int len = GetWindowTextLengthW(hBerthEdit);
                SendMessageW(hBerthEdit, EM_SETSEL, len, len);
            }
            return 0;
        }

        break;
    }

    case WM_CTLCOLOREDIT:
    {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(0, 255, 255));
        SetBkColor(hdc, RGB(0, 0, 0));
        return (LRESULT)hBlackBrush;
    }

    case WM_COMMAND:
    {
        if (HIWORD(wParam) == EN_CHANGE && LOWORD(wParam) == IDC_BERTH_EDIT)
        {
            if (hBerthEdit && hDescEdit)
            {
                // Safe read into std::wstring: allocate len+1 to allow null terminator
                int len = GetWindowTextLengthW(hBerthEdit);
                std::wstring full;
                full.resize((size_t)len + 1);
                int copied = GetWindowTextW(hBerthEdit, &full[0], len + 1);
                if (copied < 0) copied = 0;
                full.resize((size_t)copied);

                full.erase(std::remove(full.begin(), full.end(), L'\r'), full.end());
                full.erase(std::remove(full.begin(), full.end(), L'\n'), full.end());

                if ((int)full.size() >= 4)
                {
                    std::wstring first4 = full.substr(0, 4);
                    std::wstring remaining = (full.size() > 4) ? full.substr(4) : L"";
                    if ((int)remaining.size() > 4) remaining = remaining.substr(0, 4);

                    wchar_t curBerth[16] = { 0 };
                    GetWindowTextW(hBerthEdit, curBerth, _countof(curBerth));

                    if (std::wstring(curBerth) != first4)
                        SetWindowTextW(hBerthEdit, first4.c_str());

                    wchar_t bufDesc[8] = { 0 };
                    wcsncpy_s(bufDesc, remaining.c_str(), 4);
                    SetWindowTextW(hDescEdit, bufDesc);

                    SetFocus(hDescEdit);
                    int descLen = GetWindowTextLengthW(hDescEdit);
                    SendMessageW(hDescEdit, EM_SETSEL, descLen, descLen);
                }
            }
            return 0;
        }

        return 0;
    }

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
                
        if (g_havePngBackground && g_mapBitmap)
        {
            RECT rc;
            GetClientRect(hWnd, &rc);

            Gdiplus::Graphics g(hdc);
            g.ResetClip();
            g.SetInterpolationMode(Gdiplus::InterpolationModeHighQuality);
            g.DrawImage(g_mapBitmap, 0, 0, rc.right - rc.left, rc.bottom - rc.top);
        }
        else
        {
            RECT rc;
            GetClientRect(hWnd, &rc);
            HBRUSH hbr = CreateSolidBrush(RGB(0, 0, 0));
            FillRect(hdc, &rc, hbr);
            DeleteObject(hbr);
        }

        DrawBackgroundAndBerthOverlay(hWnd, hdc);

        EndPaint(hWnd, &ps);
    }
    break;

    case WM_DESTROY:
        if (hSerial != INVALID_HANDLE_VALUE) CloseHandle(hSerial);
        if (g_mapBitmap) { delete g_mapBitmap; g_mapBitmap = nullptr; }
        if (g_gdiplusToken) { Gdiplus::GdiplusShutdown(g_gdiplusToken); g_gdiplusToken = 0; }
        AppendLog("WM_DESTROY - exiting");
        PostQuitMessage(0);
        break;

    case WM_SETCURSOR:
        SetCursor(NULL);
        return TRUE;

    default:
        return DefWindowProc(hWnd, message, wParam, lParam);
    }

    return 0;
}

bool OpenSerialPort() {
    hSerial = CreateFileW(L"\\\\.\\COM21", GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, OPEN_EXISTING, 0, nullptr);
    if (hSerial == INVALID_HANDLE_VALUE) {
        MessageBoxW(nullptr, L"Failed to open COM21", L"Error", MB_OK | MB_ICONERROR);
        AppendLog("OpenSerialPort: failed to open COM21");
        return false;
    }
    DCB dcb = { 0 };
    dcb.DCBlength = sizeof(dcb);
    if (!GetCommState(hSerial, &dcb)) { AppendLog("OpenSerialPort: GetCommState failed"); return false; }
    dcb.BaudRate = 9600;
    dcb.ByteSize = 7;
    dcb.StopBits = ONESTOPBIT;
    dcb.Parity = EVENPARITY;
    if (!SetCommState(hSerial, &dcb)) { AppendLog("OpenSerialPort: SetCommState failed"); return false; }
    COMMTIMEOUTS to = { 0 };
    to.ReadIntervalTimeout = 50;
    to.ReadTotalTimeoutConstant = 50;
    to.ReadTotalTimeoutMultiplier = 10;
    SetCommTimeouts(hSerial, &to);
    AppendLog("OpenSerialPort: success");
    return true;
}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE hPrevInstance,
    _In_ LPWSTR    lpCmdLine,
    _In_ int       nCmdShow)
{
    // Install unhandled exception filter and start logging
    AppendLog("wWinMain start, cmdline=%ws", lpCmdLine ? lpCmdLine : L"(null)");
    SetUnhandledExceptionFilter(MyUnhandledExceptionFilter);

    if (lpCmdLine && wcsstr(lpCmdLine, L"--fullscreen")) {
        g_fullscreen = false;
    }

    wcscpy_s(szWindowClass, MAX_LOADSTRING, L"Hebden Bridge OCU");
    MyRegisterClass(hInstance);

    if (!InitInstance(hInstance, nCmdShow)) {
        AppendLog("InitInstance failed");
        return FALSE;
    }

    HACCEL hAccelTable = NULL;

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        if (!TranslateAccelerator(msg.hwnd, hAccelTable, &msg)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    AppendLog("wWinMain exit");
    return (int)msg.wParam;
}
