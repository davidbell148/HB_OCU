// HEBDEN BRIDGE OCU see below for change history and latest version.
// Patched to load MA01.png as background and force fixed client size 1440x1024
// V0.02 Corrected sendingof CX message.
// V0.03 Removal of obsolite code
// v0.04 Fix to SCreen draw on startup.
// v0.5 Addition of pixel off set for each berth and Inconsolata.ttf added for TD font.
// v0.06 Removal of Minimise button in menu bar
// V0.07 Embedded MA01.PNG and Inconsolata.TTF font to create a single file deployment
// v0.08 Edit fields font and background changed from B&W to Cyan on black
// v0.09 Auto focus on start up to berth field
// v0.10 Size of window now changable by values set at line 711 & FONT Spacing added.
// V0.11 Status bar text colour canged to be Black and Red or Green
// V0.12 Enforce CAPS Lock.
// V0.13 Fix berth not clearing if enter pressed and only BERT ID, eg no description
// V0.14 Gaurd added to stop clock flicker (Incomming CC messages cheecked and only actioned if berth content differs)
// v0.15 Interpose and Cancel buttons removed
// v0.20 Berth names changed to match NR Data Feed (Lines 440 to 486)
// V0.21 Addition of DRW for berth 0311 (Beep and flas description)
// v0.22 Rappid Address keys added F1 = A305 and F2 = B305
// v0.23 Berth swap added for berth 0305 to A305 & Status Bar link name changed to "LINK TO NR TD FEED"
// v0.24 Copy B305 to A305 with A305 clear
// v0.25 Link Status 5 second beep added
// V0.26 Added --fullscreen switch
// v0.27 Full screen size fixed at 1280 x 1024 and TD font size reduced in line 1636
// v0.28 Full Screen mode changed to default full screen and swithch to window by --fullscreen
// v0.29 DRW Flash time extended to 8 seconds "if (now - g_flashStart > 8000)"
// v1.0  First release version with site specific com port COM21 (2176 & 2179)
// v1.1 Berths 0317/0323 and 0318/0337 aligned to fix bug where track was not redrawn.
// v1.2 Focus watchdog to bring back focus every second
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

#include "resource.h"

#include <commctrl.h>

#include <thread>

using std::min;
using std::max;

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdiplus.lib")

#define MAX_LOADSTRING 100

// Global flag for fullscreen mode
bool g_fullscreen = true;

HINSTANCE hInst;
WCHAR szWindowClass[MAX_LOADSTRING];
// main window handle for invalidation/repaint calls
HWND g_hMainWnd = nullptr;

HANDLE hSerial = INVALID_HANDLE_VALUE;
HWND hStatus = nullptr;
HWND hEdit = nullptr;

HWND hHeadcodeEdit = nullptr;

// Manual Berth / Description controls and buttons
HWND hBerthEdit = nullptr;      // edit for berth input
HWND hDescEdit = nullptr;       // edit for description input

// forward declarations (place with other prototypes)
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
        // Let the control do its default focus handling first
        LRESULT lr = DefSubclassProc(hwnd, msg, wParam, lParam);

        // Post a message to create/replace the caret after the control finishes
        // wParam = desired caret width in pixels (0 = invisible), lParam unused
        PostMessage(hwnd, WM_CREATE_CUSTOM_CARET, (WPARAM)0 /*caretWidth*/, 0);
        return lr;
    }

    case WM_CREATE_CUSTOM_CARET:
    {
        // Remove any existing caret the control or previous code created
        HideCaret(hwnd);
        DestroyCaret();

        // If you want an invisible caret, set caretWidth = 0 and then HideCaret after CreateCaret.
        int caretWidth = (int)wParam; // e.g., 0 for invisible, 1-3 for narrow bar
        // Determine caret height from the control's font
        HDC hdc = GetDC(hwnd);
        HFONT hf = (HFONT)SendMessage(hwnd, WM_GETFONT, 0, 0);
        HFONT hOld = (HFONT)SelectObject(hdc, hf ? hf : (HFONT)GetStockObject(DEFAULT_GUI_FONT));
        TEXTMETRIC tm = { 0 };
        GetTextMetrics(hdc, &tm);
        SelectObject(hdc, hOld);
        ReleaseDC(hwnd, hdc);

        int caretHeight = std::max(1, static_cast<int>(tm.tmHeight));

        // Create the caret. If caretWidth == 0, CreateCaret with width 0 may still behave oddly on some systems;
        // create a 1px caret and immediately hide it if you truly want invisible behavior.
        if (caretWidth <= 0) {
            CreateCaret(hwnd, NULL, 1, caretHeight);
            HideCaret(hwnd); // ensure invisible
        }
        else {
            CreateCaret(hwnd, NULL, caretWidth, caretHeight);
            ShowCaret(hwnd);
        }
        return 0;
    }

    case WM_KILLFOCUS:
    {
        // Let the control handle losing focus first
        LRESULT lr = DefSubclassProc(hwnd, msg, wParam, lParam);

        // Remove our caret
        HideCaret(hwnd);
        DestroyCaret();
        return lr;
    }

    case WM_NCDESTROY:
        // Cleanup
        HideCaret(hwnd);
        DestroyCaret();
        RemoveWindowSubclass(hwnd, EditCaretSubclassProc, uIdSubclass);
        break;
    }

    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

// model helper: update berth content (declare here so callers compile)
void SetBerthContent(int idx, const std::wstring& content);

// ------------------------------------------------------------
// Status bar helpers (required for split-colour status bar)
// ------------------------------------------------------------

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

        // Let status bar draw its border (we will overpaint background)
        DefSubclassProc(hwnd, msg, wParam, lParam);

        // In SIMPLE mode, SB_GETRECT is invalid — use client rect instead
        RECT rcFull{};
        GetClientRect(hwnd, &rcFull);

        // ---- BLACK BACKGROUND ----
        HBRUSH hBlack = CreateSolidBrush(RGB(0, 0, 0));
        FillRect(hdc, &rcFull, hBlack);

        // Prepare bold font
        HFONT hFont = (HFONT)SendMessage(hwnd, WM_GETFONT, 0, 0);
        LOGFONT lf{};
        GetObject(hFont ? hFont : (HFONT)GetStockObject(DEFAULT_GUI_FONT), sizeof(lf), &lf);
        lf.lfWeight = FW_BOLD;

        HFONT hBold = CreateFontIndirect(&lf);
        HFONT hOld = (HFONT)SelectObject(hdc, hBold);

        SetBkMode(hdc, TRANSPARENT);

        //
        // ---- LEFT TEXT (white) ----
        //
        RECT rcLeft = rcFull;
        rcLeft.left += 4;

        SetTextColor(hdc, RGB(255, 255, 255));   // WHITE
        DrawTextW(hdc,
            g_statusLeft.c_str(),
            (int)g_statusLeft.size(),
            &rcLeft,
            DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);

        //
        // ---- RIGHT TEXT (green/red) ----
        //
        SIZE leftSz{};
        GetTextExtentPoint32W(hdc,
            g_statusLeft.c_str(),
            (int)g_statusLeft.size(),
            &leftSz);

        RECT rcRight = rcFull;
        rcRight.left = rcLeft.left + leftSz.cx + 12; // 12px gap

        SetTextColor(hdc, g_statusRightColor);
        DrawTextW(hdc,
            g_statusRight.c_str(),
            (int)g_statusRight.size(),
            &rcRight,
            DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);

        // Cleanup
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

// Control IDs
constexpr int IDC_BERTH_EDIT = 200;
constexpr int IDC_DESC_EDIT = 201;
constexpr int IDC_INTERPOSE = 202;
constexpr int IDC_CANCEL = 203;


// layout grid (visible to WndProc)
// For 1:1 mapping set these to the map character dimensions.
// Your map.txt is 82 columns by 26 lines, but 80 used to give greater control:
constexpr int gridCols = 82;
constexpr int gridRows = 60;

void SetStatusBarLink(bool ok)
{
    static bool lastState = true;        // remember previous state
    static bool firstCall = true;

    // Detect change (OK → FAILED or FAILED → OK)
    bool changed = false;
    if (!firstCall && ok != lastState)
        changed = true;

    lastState = ok;
    firstCall = false;

    // Update status bar text + colour
    if (ok)
    {
        g_statusRight = L"OK";
        g_statusRightColor = RGB(0, 160, 0);   // green
    }
    else
    {
        g_statusRight = L"FAILED";
        g_statusRightColor = RGB(200, 0, 0);   // red
    }

    if (hStatus && IsWindow(hStatus))
        InvalidateRect(hStatus, nullptr, TRUE);

    // If state changed, start a 10‑second beep thread
    if (changed)
    {
        std::thread([]() {
            ULONGLONG start = GetTickCount64();
            while (GetTickCount64() - start < 5000)   // 5 seconds
            {
                Beep(1000, 5000);   // 1kHz, 5000ms beep
                //Sleep(0);        // 0.s gap (adjust as you like)
            }
            }).detach();
    }
}
std::wstring statusText = L"";

// Logging flags kept (disabled) so existing code that queries them still compiles.
// We set them to false because the log UI has been removed.
bool logPaused = false;
bool logEnabled = false;

// Grid design tool to show grid for berth alignment
bool g_showDebugGrid = false;   // set to false when done aligning

// --- Flashing alert state for berth 0311 ---
bool g_flash0311 = false;
bool g_flashVisible = true;
ULONGLONG g_flashStart = 0;

// forward declaration (place with other prototypes)
static bool TestDrawMapUTF8(HWND hWnd, const char* filename, int anchorCol, int anchorRow);

HBRUSH hBlackBrush;
COLORREF berthTextColor = RGB(0, 255, 255); // cyan for berth content
COLORREF berthLabelColor = RGB(255, 255, 255); // white for berth labels
// fixed pixel width for berth content fields (computed at InitInstance)
int berthFieldWidth = 0;

// berthNames holds the visible berth label for each grid slot; empty = dummy/hidden
std::vector<std::wstring> berthNames;
// model: current content (description/headcode) for each berth cell
std::vector<std::wstring> berthContents;
// Per-berth pixel offsets (applied to overlay origin). Default {0,0}.
std::vector<POINT> berthPixelOffsets;
// Forward declaration for helper that computes the paint rectangle for a berth.
static RECT GetBerthPaintRect(HWND hw, int idx);


// Set per-berth pixel offset by column/row
void SetBerthPixelOffset(int col, int row, int dx, int dy) {
    if (col < 0 || col >= gridCols || row < 0 || row >= gridRows) return;
    int idx = row * gridCols + col;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x = dx;
    berthPixelOffsets[idx].y = dy;
    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (hw) InvalidateRect(hw, nullptr, TRUE);

}

// Set per-berth pixel offset by index
void SetBerthPixelOffsetByIndex(int idx, int dx, int dy) {
    if (idx < 0 || idx >= gridCols * gridRows) return;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x = dx;
    berthPixelOffsets[idx].y = dy;
    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (hw) InvalidateRect(hw, nullptr, TRUE);

}

// Nudge helper (relative) by index
void NudgeBerthOffsetByIndex(int idx, int ndx, int ndy) {
    if (idx < 0 || idx >= gridCols * gridRows) return;
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });
    berthPixelOffsets[idx].x += ndx;
    berthPixelOffsets[idx].y += ndy;
    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (hw) InvalidateRect(hw, nullptr, TRUE);

}

// ------------------------------------------------------------
// Normalise incoming berth names (aliases)
// ------------------------------------------------------------
static std::wstring NormalizeBerth(const std::wstring& b)
{
    // Add all aliases here
    if (b == L"0305") return L"A305";


    return b;
}

// --- Helpers and prototypes for berth model and UI updates ---
// Forward prototypes used by WM_COMMAND and other code that may appear earlier
POINT GetCellOrigin(HWND hWnd, int col, int row); // already implemented later; prototype ensures calls compile
void SendCC(const std::string& headcode, const std::wstring& berth); // implemented later; prototype
void SendCB(const std::wstring& berth); // implemented later; prototype

// GDI+ globals for PNG background
ULONG_PTR g_gdiplusToken = 0;
Gdiplus::Bitmap* g_mapBitmap = nullptr;
bool g_havePngBackground = false;

// Helper: load PNG and mark background present (call during InitInstance)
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
        if (g_hMainWnd) InvalidateRect(g_hMainWnd, nullptr, TRUE);
    }
    else {
        delete g_mapBitmap;
        g_mapBitmap = nullptr;
        g_havePngBackground = false;
    }
}
// LOAD EMBEDDED FONT
#pragma optimize("", off)
static void LoadEmbeddedFont()
{
    static bool loaded = false;
    if (loaded) return;

    HRSRC hRes = FindResource(nullptr, MAKEINTRESOURCE(IDR_INCONSOLATA_TTF), RT_RCDATA);
    if (!hRes) {
        MessageBox(nullptr, L"FindResource failed", L"DEBUG", MB_OK);
        return;
    }

    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) {
        MessageBox(nullptr, L"LoadResource failed", L"DEBUG", MB_OK);
        return;
    }

    DWORD size = SizeofResource(nullptr, hRes);
    void* pData = LockResource(hMem);
    if (!pData) {
        MessageBox(nullptr, L"LockResource failed", L"DEBUG", MB_OK);
        return;
    }

    DWORD nFonts = 0;
    HANDLE hFont = AddFontMemResourceEx(pData, size, nullptr, &nFonts);

    if (hFont && nFonts > 0)
        loaded = true;
}
#pragma optimize("", on)
// -----------------------------------------------------------------------------
// Hard-coded berth placement helper
// Call HardcodeBerthPlacements() once after LoadMapFile(...) in InitInstance.
// -----------------------------------------------------------------------------
static void HardcodeBerthPlacements()
{
    // Ensure berth arrays are sized for the grid
    if ((int)berthNames.size() != gridCols * gridRows) berthNames.assign(gridCols * gridRows, L"");
    if ((int)berthContents.size() != gridCols * gridRows) berthContents.assign(gridCols * gridRows, L"");
    if ((int)berthPixelOffsets.size() != gridCols * gridRows) berthPixelOffsets.assign(gridCols * gridRows, POINT{ 0,0 });


    // Hard-coded placements 
    // Adjust any line below if you want to move a berth manually.
    // Horizontal (- to the left + to the right), Vertical (- up and + down)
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
    SetBerthPixelOffset(62, 15, 0, -24); // large off set to pull back ontop of 0317
    SetBerthAt(67, 18, L"0320");
    SetBerthPixelOffset(67, 18, -2, -2);
    SetBerthAt(73, 18, L"0322"); 
    SetBerthPixelOffset(73, 18, -0, -2);
    SetBerthAt(52, 26, L"0318");
    SetBerthPixelOffset(52, 26, -8, +8);
    SetBerthAt(52, 27, L"0337");
    SetBerthPixelOffset(52, 27, -8, -7); // large off set to pull back ontop of 0318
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
    SetBerthAt(23, 49, L"1505"); //HBDM
    SetBerthPixelOffset(23, 49, -2, -16);// large off set to pull back ontop of 1501
    SetBerthAt(23, 48, L"1501"); //HBDM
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

// ----------------------------
// ANSI/ASCII map rendering helpers
// ----------------------------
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

// Globals for map drawing
HFONT g_hMonoFont = nullptr;
int g_charW = 8;
int g_charH = 16;
AnsiGraphic g_mapGraphic;
bool g_haveMapGraphic = false;
int g_mapAnchorCol = 0;
int g_mapAnchorRow = 0;

// Update berth content model and repaint only the affected cell.
// idx: grid index (row*gridCols + col). content: text to display (empty to clear).
void SetBerthContent(int idx, const std::wstring& content)
{
    if (idx < 0) return;

    // Ensure vector sized
    if ((int)berthContents.size() != gridCols * gridRows) berthContents.assign(gridCols * gridRows, L"");
    if (idx >= (int)berthContents.size()) return;

    // Update model
    berthContents[idx] = content;

    // Compute the cell rectangle in client coordinates and invalidate only that area.
    int row = idx / gridCols;
    int col = idx % gridCols;
    HWND hw = g_hMainWnd ? g_hMainWnd : GetActiveWindow();
    if (!hw) {
        // fallback: full invalidate if no main window handle
        InvalidateRect(nullptr, nullptr, TRUE);
        return;
    }

    POINT p = GetCellOrigin(hw, col, row);
    int cellW = (g_charW > 0) ? g_charW : 8;
    int cellH = (g_charH > 0) ? g_charH : 16;
    // Expand a little to include overlay background padding
    // widen invalidation to cover the full content width (at least 4 chars)
    int maxChars = 4;
    if (!content.empty()) maxChars = std::max(maxChars, (int)content.size());
    // Invalidate the full paint rect for this berth so offsets don't clip
    RECT rc = GetBerthPaintRect(hw, idx);
    InvalidateRect(hw, &rc, TRUE);


}


HFONT CreateMonoFont(int pixelHeight)
{
    LOGFONT lf = {};
    lf.lfHeight = -pixelHeight;   // IMPORTANT: negative = character height, not cell height
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfPitchAndFamily = FIXED_PITCH | FF_DONTCARE;

    wcscpy_s(lf.lfFaceName, L"Inconsolata");

    HFONT hFont = CreateFontIndirectW(&lf);

    // Measure metrics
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
// -----------------------------------------------------------------------------
// Fixed window sizing helpers
// -----------------------------------------------------------------------------
// These rely on the existing globals: g_hMonoFont, g_charW, g_charH,
// g_mapGraphic, gridCols, gridRows, and g_hMainWnd.
// Call EnforceFixedWindowSize(g_hMainWnd) after LoadMapFile(...) completes.

static bool ComputeDesiredOuterWindowSize(HWND hwnd, int& outerW, int& outerH)
{
    if (!hwnd) return false;

    // Force client size to 1280x1024 not H is smaller due to status bar
    int desiredClientW = 1280;
    int desiredClientH = 1024;

    // Compute outer window rectangle for the desired client area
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

    // Remove resizing decorations and maximize box
    DWORD style = (DWORD)GetWindowLongPtr(hwnd, GWL_STYLE);
    DWORD newStyle = style & ~(WS_THICKFRAME | WS_MAXIMIZEBOX);
    SetWindowLongPtr(hwnd, GWL_STYLE, (LONG_PTR)newStyle);

    // Apply the new outer size while preserving current position
    RECT cur;
    GetWindowRect(hwnd, &cur);
    SetWindowPos(hwnd, nullptr, cur.left, cur.top, outerW, outerH,
        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);

    // Reapply to ensure min/max tracking is effectively applied
    SetWindowPos(hwnd, nullptr, cur.left, cur.top, outerW, outerH,
        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}
// Optional: call this from your WndProc WM_GETMINMAXINFO case to lock min/max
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

// Compute client-derived right panel width so overlay positions follow the map
POINT GetCellOrigin(HWND hWnd, int col, int row)
{
    int editWidth = 0;
    RECT rc = { 0 };
    int clientW = 0;
    int clientH = 0;
    if (hWnd && GetClientRect(hWnd, &rc)) { clientW = rc.right - rc.left; clientH = rc.bottom - rc.top; }
    int rightPanelWidth = std::max<int>(350, clientW - editWidth);

    // Derive map pixel width from parsed graphic when available, otherwise fall back
    int mapPixelWidth = (g_mapGraphic.width > 0 && g_charW > 0) ? (g_mapGraphic.width * g_charW) : rightPanelWidth;

    // Use exact per-character cell width/height so mapping is 1:1 with the drawn map
    int colWidth = (g_charW > 0) ? g_charW : std::max<int>(mapPixelWidth / gridCols, 1);
    int rowHeight = (g_charH > 0) ? g_charH : std::max<int>(g_charH + 8, 1);

    POINT p = { editWidth + col * colWidth, row * rowHeight };
    return p;
}

// Compute the pixel rectangle that will be painted for a berth index.
// Uses current font metrics and per-berth offset to return the full area
// that DrawBackgroundAndBerthOverlay would fill for that berth's text.
// Full replacements for GetBerthPaintRect and DrawBackgroundAndBerthOverlay
// These versions account for per-character extra spacing (SetTextCharacterExtra),
// include a safety padding, and clamp to the client rect so the rightmost glyph
// will not be clipped.
// Full replacements: GetBerthPaintRect and DrawBackgroundAndBerthOverlay
// Adjusted so left padding matches right padding (no asymmetric black gap).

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

    // Must match drawing code
    const int extraSpacing = 5;   // pixels between characters
    const int safetyPad = 2;      // symmetric padding applied to both sides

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

    rc.left = tx - 2 - safetyPad;                 // left includes same safety pad
    rc.top = ty - 1;
    rc.right = tx + effectiveWidth + safetyPad;   // right includes safety pad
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


// New overlay drawing function to use in WM_PAINT
void DrawBackgroundAndBerthOverlay(HWND hWnd, HDC hdc)
{
    if (!hWnd || !hdc) return;

    // Ensure arrays sized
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
    HBRUSH hWhite = CreateSolidBrush(RGB(255, 255, 255)); // flash colour for 0311

    RECT clientRc;
    GetClientRect(hWnd, &clientRc);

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

            // Compute origin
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

            // Background rect for current text
            RECT rcBg = {
                tx - 2 - safetyPad,
                ty - 1,
                tx + effectiveWidth + safetyPad,
                ty + textSz.cy + 1
            };

            // Clamp
            if (rcBg.left < clientRc.left) rcBg.left = clientRc.left;
            if (rcBg.top < clientRc.top) rcBg.top = clientRc.top;
            if (rcBg.right > clientRc.right) rcBg.right = clientRc.right;
            if (rcBg.bottom > clientRc.bottom) rcBg.bottom = clientRc.bottom;

            // Flashing logic: ONLY berth 0311 changes background colour
            bool is0311 = (berthNames[idx] == L"0311");

            // Background is ALWAYS black
            FillRect(hdc, &rcBg, hBlack);

            // Flash logic: hide text when flashVisible == false
            bool hideText = (is0311 && g_flash0311 && !g_flashVisible);
            if (hideText)
            {
                // Skip drawing text entirely
                SetTextCharacterExtra(hdc, oldExtra);
                continue;
            }
            // Overflow correction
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

            // Draw text
            TextOutW(hdc, tx, ty, content.c_str(), len);

            SetTextCharacterExtra(hdc, oldExtra);
        }
    }

    DeleteObject(hBlack);
    DeleteObject(hWhite);
    SelectObject(hdc, hOldFont);
}
// Model-only SetBerthAt: update berthNames and trigger a full repaint.
// Per-berth invalidation was causing described-only flicker and PNG damage.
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
        // FULL WINDOW INVALIDATION — fixes described-only flicker and PNG damage
        InvalidateRect(hw, nullptr, TRUE);
    }
}

void SetBerthAtIndex(int idx, const std::wstring& name)
{
    if (idx < 0 || idx >= gridCols * gridRows) return;
    int col = idx % gridCols;
    int row = idx / gridCols;
    SetBerthAt(col, row, name);
}

// Helpers to set/remove berths at runtime
void SetBerthAt(int col, int row, const std::wstring& name);
void SetBerthAtIndex(int idx, const std::wstring& name);


// Link status helper (status bar colored text)
COLORREF statusColor = RGB(192, 0, 0); // default red (fail)

// Forward declarations
ATOM MyRegisterClass(HINSTANCE hInstance);
BOOL InitInstance(HINSTANCE, int);
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

// Subclass proc for status bar
LRESULT CALLBACK StatusBarSubclassProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

// Serial thread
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
void SendCC(const std::string& headcode, const std::wstring& berth);
void SendCB(const std::wstring& berth);

// ------------------------------------------------------------
// Protocol constants and state
// ------------------------------------------------------------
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


// --- Headcode map ---
std::unordered_map<std::string, std::string> headcodeMap;

// ------------------------------------------------------------
// Utility functions
// ------------------------------------------------------------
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
    //msg.push_back(SOH);
    //msg += DST;
    //msg += SRC;
    msg.push_back(STX);
    msg.push_back((char)repeatAscii);
    msg += classificationText;
    msg.push_back(ETX);
    unsigned char bcc = CalculateSendBCC(msg);
    msg.push_back((char)bcc);
    return msg;
}


// ------------------------------------------------------------
// Senders
// ------------------------------------------------------------
void SendCQ() {
    cqRepeat = 0;
    std::string cqText = "CQTHE QUICK BROWN FOX JUMPS OVER THE LAZY DOGS TAIL 0123456789";
    std::string msg = BuildMessagePS9(cqText, (unsigned char)('0' + cqRepeat));
    DWORD written;
    WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
    }

void SendCT() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[8];
    sprintf_s(buf, "%02d%02d", st.wHour, st.wMinute);
    std::string ctText = "CT" + std::string(buf);
    std::string msg = BuildMessagePS9(ctText, (unsigned char)('0' + ctRepeat));
    DWORD written;
    WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
        lastCTSent = GetTickCount64();
    awaitingCTAck = true;
}

void SendCX() {
    std::string msg;
    //msg.push_back(SOH);
    //msg += DST;
    //msg += SRC;
    msg.push_back(STX);
    msg.push_back('0' + ctRepeat);
    msg += "CXTRVC";
    msg.push_back(ETX);
    unsigned char bcc = 0;
    for (size_t i = 1; i < msg.size(); ++i) bcc ^= (unsigned char)msg[i];
    msg.push_back(bcc);
    DWORD written;
    WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
    }

void SendCC(const std::string& headcode, const std::wstring& berth) {
    std::string msg;
    //msg.push_back(SOH);
    //msg += DST;
    //msg += SRC;
    msg.push_back(STX);
    msg.push_back('0' + ctRepeat);
    msg += "CC";
    msg += std::string(berth.begin(), berth.end());
    msg += headcode;
    msg.push_back(ETX);

    unsigned char bcc = 0;
    for (size_t i = 1; i < msg.size(); ++i) bcc ^= (unsigned char)msg[i];
    msg.push_back(bcc);

    DWORD written;
    WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
    }

void SendCB(const std::wstring& berth) {
    std::string msg;
    //msg.push_back(SOH);
    //msg += DST;
    //msg += SRC;
    msg.push_back(STX);
    msg.push_back('0' + ctRepeat);
    msg += "CB";
    msg += std::string(berth.begin(), berth.end());
    msg.push_back(ETX);
    unsigned char bcc = 0;
    for (size_t i = 1; i < msg.size(); ++i) bcc ^= (unsigned char)msg[i];
    msg.push_back(bcc);
    DWORD written;
    WriteFile(hSerial, msg.c_str(), (DWORD)msg.size(), &written, nullptr);
   }

// ------------------------------------------------------------
// Auto‑merge: If B305 has content and A305 is empty,
// move B305 → A305.
// ------------------------------------------------------------
static void AutoMergeA305B305()
{
    int idxA = -1;
    int idxB = -1;

    // Find A305 and B305 in berthNames
    for (size_t i = 0; i < berthNames.size(); ++i)
    {
        if (berthNames[i] == L"A305") idxA = (int)i;
        if (berthNames[i] == L"B305") idxB = (int)i;
    }

    if (idxA < 0 || idxB < 0)
        return; // one or both not present on this map

    const std::wstring& a = berthContents[idxA];
    const std::wstring& b = berthContents[idxB];

    // If A305 is empty and B305 has content → move it
    if (a.empty() && !b.empty())
    {
        SetBerthContent(idxA, b);   // copy B → A
        SetBerthContent(idxB, L""); // clear B

        // Trigger repaint
        if (HWND hw = GetActiveWindow())
            InvalidateRect(hw, nullptr, TRUE);
    }
}

// ------------------------------------------------------------
// Parse CA/CB/CC messages and update berth fields
// ------------------------------------------------------------
void HandleBerthMessage(const std::string& type, const std::string& payload)
{
    // ============================
    // CA MESSAGE
    // ============================
    if (type == "CA")
    {
        if (payload.size() < 10) return;

        std::string fromBerth = payload.substr(2, 4);
        std::string toBerth = payload.substr(6, 4);
        std::string content = (payload.size() > 10) ? payload.substr(10, 4) : std::string();

        // --- Normalise both berths ---
        std::wstring wFrom = NormalizeBerth(std::wstring(fromBerth.begin(), fromBerth.end()));
        std::wstring wTo = NormalizeBerth(std::wstring(toBerth.begin(), toBerth.end()));
        std::wstring wContent(content.begin(), content.end());

        // --- Clear FROM berth ---
        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wFrom)
            {
                SetBerthContent((int)i, L"");
                break;
            }
        }

        // --- Load TO berth ---
        for (size_t i = 0; i < berthNames.size(); ++i)
        {
            if (!berthNames[i].empty() && berthNames[i] == wTo)
            {
                SetBerthContent((int)i, wContent);
                break;
            }
        }
        AutoMergeA305B305();
        // --- Trigger alert when berth 0311 receives a train ---
        if (wTo == L"0311" && !wContent.empty())
        {
            PostMessage(g_hMainWnd, WM_APP + 200, 0, 0);
        }

        if (HWND hw = GetActiveWindow())
            InvalidateRect(hw, nullptr, TRUE);

        return;
    }

    // ============================
    // CC MESSAGE
    // ============================
    else if (type == "CC")
    {
        if (payload.size() < 6) return;

        std::string berth = payload.substr(2, 4);
        std::string content = (payload.size() > 6) ? payload.substr(6, 4) : std::string();

        // --- Normalise berth ---
        std::wstring wBerth = NormalizeBerth(std::wstring(berth.begin(), berth.end()));
        std::wstring wContent(content.begin(), content.end());

        // Trim helper
        auto Normalize = [](const std::wstring& s) -> std::wstring {
            size_t a = 0;
            while (a < s.size() && iswspace(s[a])) ++a;
            size_t b = s.size();
            while (b > a && iswspace(s[b - 1])) --b;
            return s.substr(a, b - a);
            };

        // Find berth index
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

        if (HWND hw = GetActiveWindow())
            InvalidateRect(hw, nullptr, TRUE);

        return;
    }

    // ============================
    // CB MESSAGE
    // ============================
    else if (type == "CB")
    {
        if (payload.size() < 6) return;

        std::string berth = payload.substr(2, 4);

        // --- Normalise berth ---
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

        if (HWND hw = GetActiveWindow())
            InvalidateRect(hw, nullptr, TRUE);

        return;
    }
}

// ------------------------------------------------------------
// Headcode loader + list view
// ------------------------------------------------------------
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

// Subclass proc for single-line edit controls to catch Enter key and trigger Interpose/Cancel
LRESULT CALLBACK EditEnterSubclassProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData)
{
    switch (uMsg) {

    case WM_GETDLGCODE:
        // Allow parent window to receive ALL keys (F1, F2, arrows, etc.)
        return DLGC_WANTALLKEYS;

    case WM_KEYDOWN:

        // *** NEW: Forward F1/F2 to parent ***
        if (wParam == VK_F1 || wParam == VK_F2)
        {
            HWND hParent = GetParent(hwnd);
            if (hParent)
                SendMessage(hParent, WM_KEYDOWN, wParam, lParam);

            return 0;   // swallow inside edit control
        }

        // *** EXISTING ENTER LOGIC — unchanged ***
        if (wParam == VK_RETURN) {

            HWND hParent = GetParent(hwnd);
            if (!hParent || !IsWindow(hParent))
                return 0;

            HWND hBerth = GetDlgItem(hParent, IDC_BERTH_EDIT);
            HWND hDesc = GetDlgItem(hParent, IDC_DESC_EDIT);

            if (!hBerth || !hDesc)
                return 0;

            // Read both fields
            wchar_t berthBuf[16] = {};
            wchar_t descBuf[16] = {};

            GetWindowTextW(hBerth, berthBuf, _countof(berthBuf));
            GetWindowTextW(hDesc, descBuf, _countof(descBuf));

            std::wstring berthStr = berthBuf;
            std::wstring descStr = descBuf;

            // Trim whitespace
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
                    SetBerthContent(foundIdx, L"");
                    SendCB(berthStr);
                }

                SetWindowTextW(hBerth, L"");
                SetWindowTextW(hDesc, L"");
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
                    SetBerthContent(foundIdx, descStr);

                    std::string aDesc(descStr.begin(), descStr.end());
                    std::wstring wBerthW = berthStr;

                    SendCC(aDesc, wBerthW);
                }

                SetWindowTextW(hBerth, L"");
                SetWindowTextW(hDesc, L"");
                SetFocus(hBerth);
                SendMessageW(hBerth, EM_SETSEL, -1, -1);
                return 0;
            }

            return 0;
        }
        break;

    case WM_CHAR:
        if (wParam == L'\r' || wParam == VK_RETURN)
            return 0; // swallow beep
        break;

    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, EditEnterSubclassProc, uIdSubclass);
        break;
    }

    return DefSubclassProc(hwnd, uMsg, wParam, lParam);
}
// ------------------------------------------------------------
// InitInstance, WndProc
// ------------------------------------------------------------
ATOM MyRegisterClass(HINSTANCE hInstance) {
    WNDCLASSEXW wcex = {};
    wcex.cbSize = sizeof(WNDCLASSEX);
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wcex.hCursor = LoadCursor(nullptr, IDC_ARROW);
    // Use a black background for the main window
    wcex.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wcex.lpszClassName = szWindowClass;
    wcex.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);
    return RegisterClassExW(&wcex);
}
BOOL InitInstance(HINSTANCE hInstance, int nCmdShow) {
    hInst = hInstance;

    // Initialize GDI+ for PNG support
    Gdiplus::GdiplusStartupInput gdiplusStartupInput;
    if (Gdiplus::GdiplusStartup(&g_gdiplusToken, &gdiplusStartupInput, nullptr) == Gdiplus::Ok) {
        g_mapBitmap = Gdiplus::Bitmap::FromFile(L"MA01.png");
        if (g_mapBitmap && g_mapBitmap->GetLastStatus() == Gdiplus::Ok) {
            g_havePngBackground = true;
        }
        else {
            if (g_mapBitmap) { delete g_mapBitmap; g_mapBitmap = nullptr; }
            g_havePngBackground = false;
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
        L"Hebden Bridge O.C.U - v1.1 - © DB Systems 2026",
        style, winX, winY, winW, winH,
        nullptr, nullptr, hInstance, nullptr);
    if (!hWnd) return FALSE;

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

    // ⭐ Allow this process to take foreground at any time
    AllowSetForegroundWindow(ASFW_ANY);

    // ⭐ Force initial focus
    SetForegroundWindow(hWnd);
    SetActiveWindow(hWnd);
    SetFocus(hWnd);

    if (hBerthEdit && IsWindow(hBerthEdit))
        SetFocus(hBerthEdit);

    if (g_fullscreen) {
        SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    }

    LoadPngBackgroundIfPresent();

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
        CreateThread(nullptr, 0, SerialReaderThread, hWnd, 0, nullptr);
        SetTimer(hWnd, 1, 30000, NULL);
    }

    berthNames.assign(gridCols * gridRows, L"");
    berthContents.assign(gridCols * gridRows, L"");

    HardcodeBerthPlacements();

    InvalidateRect(hWnd, nullptr, TRUE);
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

    // ⭐ Strong focus watchdog timer
    SetTimer(hWnd, 999, 100, NULL);

    return TRUE;
}


// ------------------------------------------------------------
// WndProc
// ------------------------------------------------------------
LRESULT CALLBACK WndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    // ⭐ Hidden escape hotkey (Ctrl+Shift+F12)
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

        // ⭐ Prevent other windows from activating
    case WM_MOUSEACTIVATE:
        return MA_ACTIVATE;

    case WM_ERASEBKGND:
        if (g_havePngBackground)
            return 1;
        break;

    case WM_ACTIVATE:
        if (wParam != WA_INACTIVE && !IsChild(hWnd, GetFocus()))
            SetFocus(hBerthEdit);
        break;

    case WM_APP + 1:
        if (hBerthEdit)
            SetFocus(hBerthEdit);
        return 0;

    case WM_CTLCOLORSTATIC:
        return (INT_PTR)hBlackBrush;

    case WM_APP + 200:
        Beep(1000, 1500);
        g_flash0311 = true;
        g_flashVisible = true;
        g_flashStart = GetTickCount64();
        SetTimer(hWnd, 200, 600, NULL);
        return 0;

    case WM_TIMER:

        // Existing timers unchanged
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
                    InvalidateRect(hWnd, &rc0311, TRUE);
                else
                    InvalidateRect(hWnd, nullptr, TRUE);
            }
            else
            {
                g_flashVisible = !g_flashVisible;

                if (haveRect)
                    InvalidateRect(hWnd, &rc0311, TRUE);
                else
                    InvalidateRect(hWnd, nullptr, TRUE);
            }
        }

        // ⭐ STRONG FOCUS WATCHDOG (ID 999)
        else if (wParam == 999)
        {
            HWND fg = GetForegroundWindow();

            if (fg != hWnd && fg != NULL)
            {
                DWORD fgThread = GetWindowThreadProcessId(fg, nullptr);
                DWORD thisThread = GetCurrentThreadId();

                // 1. Join input queues
                AttachThreadInput(thisThread, fgThread, TRUE);

                // 2. Fake a user input event (required by Windows)
                INPUT inp = { 0 };
                inp.type = INPUT_MOUSE;
                inp.mi.dwFlags = MOUSEEVENTF_MOVE;
                SendInput(1, &inp, sizeof(INPUT));

                // 3. Steal focus
                SetForegroundWindow(hWnd);
                SetActiveWindow(hWnd);
                SetFocus(hWnd);

                if (hBerthEdit && IsWindow(hBerthEdit))
                    SetFocus(hBerthEdit);

                // 4. Detach queues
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

    // ------------------------------------------------------------
    // Edit control colours
    // ------------------------------------------------------------
    case WM_CTLCOLOREDIT:
    {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(0, 255, 255));
        SetBkColor(hdc, RGB(0, 0, 0));
        return (LRESULT)hBlackBrush;
    }

    // ------------------------------------------------------------
    // Manual berth entry logic
    // ------------------------------------------------------------
    case WM_COMMAND:
    {
        if (HIWORD(wParam) == EN_CHANGE && LOWORD(wParam) == IDC_BERTH_EDIT)
        {
            if (hBerthEdit && hDescEdit)
            {
                int len = GetWindowTextLengthW(hBerthEdit);
                std::wstring full(len, L'\0');
                GetWindowTextW(hBerthEdit, &full[0], len + 1);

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

    // ------------------------------------------------------------
    // PAINT — FULL, CORRECTED, NO CLIPPING
    // ------------------------------------------------------------
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);

        // Remove Windows clipping region
        SelectClipRgn(hdc, NULL);

        // Draw PNG background (full window)
        if (g_havePngBackground && g_mapBitmap)
        {
            RECT rc;
            GetClientRect(hWnd, &rc);

            Gdiplus::Graphics g(hdc);
            g.ResetClip();   // remove GDI+ clip too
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

        // Draw overlay (berths, rectangles, text)
        DrawBackgroundAndBerthOverlay(hWnd, hdc);

        EndPaint(hWnd, &ps);
    }
    break;

    // ------------------------------------------------------------
    // Cleanup
    // ------------------------------------------------------------
    case WM_DESTROY:
        if (hSerial != INVALID_HANDLE_VALUE) CloseHandle(hSerial);
        if (g_mapBitmap) { delete g_mapBitmap; g_mapBitmap = nullptr; }
        if (g_gdiplusToken) { Gdiplus::GdiplusShutdown(g_gdiplusToken); g_gdiplusToken = 0; }
        PostQuitMessage(0);
        break;

    default:
        return DefWindowProc(hWnd, message, wParam, lParam);
    }

    return 0;
}
// ------------------------------------------------------------
// Serial port open and reader thread
// ------------------------------------------------------------
bool OpenSerialPort() {
    hSerial = CreateFileW(L"\\\\.\\COM21", GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, OPEN_EXISTING, 0, nullptr);
    if (hSerial == INVALID_HANDLE_VALUE) {
        MessageBoxW(nullptr, L"Failed to open COM21", L"Error", MB_OK | MB_ICONERROR);
        return false;
    }
    DCB dcb = { 0 };
    dcb.DCBlength = sizeof(dcb);
    if (!GetCommState(hSerial, &dcb)) return false;
    dcb.BaudRate = 9600;
    dcb.ByteSize = 7;
    dcb.StopBits = ONESTOPBIT;
    dcb.Parity = EVENPARITY;
    if (!SetCommState(hSerial, &dcb)) return false;
    COMMTIMEOUTS to = { 0 };
    to.ReadIntervalTimeout = 50;
    to.ReadTotalTimeoutConstant = 50;
    to.ReadTotalTimeoutMultiplier = 10;
    SetCommTimeouts(hSerial, &to);
    return true;
}

// ------------------------------------------------------------
// Serial reader thread (complete implementation)
// ------------------------------------------------------------
DWORD WINAPI SerialReaderThread(LPVOID lpParam) {
    HWND hWnd = (HWND)lpParam;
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

                // --- Handle single‑byte control codes immediately ---
                if (c == ACK) {
                    if (currentState == STATE_CQ) {
                        ackCount++;
                        if (ackCount >= 5) {
                            currentState = STATE_CT;
                            ackCount = 0;
                            cqRepeat = 0;
                            SetStatusBarLink(true);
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
                            SetStatusBarLink(false);
                            SendCQ();
                        }
                    }
                    continue;
                }

                // --- Accumulate framed messages ---
                frameBuffer.push_back((char)c);

                // Detect ETX + BCC (ensure BCC is present in same read)
                if (c == ETX && i + 1 < bytesRead) {
                    frameBuffer.push_back((char)buffer[i + 1]); // include BCC
                    std::string raw = frameBuffer;
                    frameBuffer.clear();
                    i++; // skip BCC

                    DWORD bytesWritten;
                    if (ValidateMessage(raw)) {
                        size_t stxPos = raw.find(STX);
                        size_t etxPos = raw.find(ETX);
                        if (stxPos != std::string::npos && etxPos != std::string::npos) {
                            std::string payload = raw.substr(stxPos + 2, etxPos - (stxPos + 2));
                            if (payload.size() >= 2) {
                                std::string type = payload.substr(0, 2);
                                if (type == "CA" || type == "CB" || type == "CC") {
                                    HandleBerthMessage(type, payload);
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
                                SetStatusBarLink(false);
                                SendCQ();
                            }
                        }
                    }
                }
            } // end for each byte
        } // end if bytesRead > 0

        // --- Timeout check for CT ACK (only when we're awaiting an ACK) ---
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
                    SetStatusBarLink(false);
                    SendCQ();
                }
            }
        }

        Sleep(10);
    } // end while

    return 0;
}

// ------------------------------------------------------------
// WinMain
// ------------------------------------------------------------
int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE hPrevInstance,
    _In_ LPWSTR    lpCmdLine,
    _In_ int       nCmdShow)
{
    // Parse command line for --fullscreen
    if (lpCmdLine && wcsstr(lpCmdLine, L"--fullscreen")) {
        g_fullscreen = false;
    }

    // No resource file in this single-file build: set window class name directly
    wcscpy_s(szWindowClass, MAX_LOADSTRING, L"Hebden Bridge OCU");
    MyRegisterClass(hInstance);

    if (!InitInstance(hInstance, nCmdShow)) {
        return FALSE;
    }

    // No accelerator resource available in this build
    HACCEL hAccelTable = NULL;

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        if (!TranslateAccelerator(msg.hwnd, hAccelTable, &msg)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    return (int)msg.wParam;
}