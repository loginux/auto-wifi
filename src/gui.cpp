#include "gui.h"
#include "config.h"
#include "portal_auth.h"
#include "utils.h"
#include "wifi_manager.h"

#ifdef _WIN32
#include "../res/resource.h"
#include <commctrl.h>
#include <shellapi.h>
#else
#include <csignal>
#include <iostream>
#endif

#include <atomic>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#define AUTOWIFI_COMPILER_NAME L"MSVC/MT"
#else
#define AUTOWIFI_COMPILER_NAME L"MinGW/static"
#endif

#ifdef _WIN32
#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif
#ifndef WM_GETDPISCALEDSIZE
#define WM_GETDPISCALEDSIZE 0x02E4
#endif

namespace {

const wchar_t* kWindowClassName = L"AutoWiFiMainWindowClass";
const wchar_t* kWindowTitle = L"AutoWiFi - Windows 自动认证连接助手 (802.1X & Portal)";
const int kDesignWidth = 596;
const int kDesignHeight = 730;

struct AppState {
    HINSTANCE hInst = nullptr;
    HWND hWnd = nullptr;
    UINT dpi = 96;
    HFONT hFont = nullptr;
    HFONT hBoldFont = nullptr;
    NOTIFYICONDATAW nid = {};
    bool tray_added = false;
    bool first_minimize_notified = false;
    std::vector<HWND> child_windows;

    // Controls
    HWND hComboSsid = nullptr;
    HWND hBtnScan = nullptr;
    HWND hComboAuthMode = nullptr;
    HWND hEditUsername = nullptr;
    HWND hEditPassword = nullptr;
    HWND hChkShowPwd = nullptr;
    HWND hLblDomainOrPsk = nullptr;
    HWND hEditDomainOrPsk = nullptr;

    HWND hEditPortalUrl = nullptr;
    HWND hComboPortalMethod = nullptr;
    HWND hEditUserField = nullptr;
    HWND hEditPassField = nullptr;
    HWND hEditExtraParams = nullptr;

    HWND hChkAutoConnect = nullptr;
    HWND hEditInterval = nullptr;
    HWND hChkAutoStart = nullptr;

    HWND hBtnConnect = nullptr;
    HWND hBtnDisconnect = nullptr;
    HWND hBtnTestNet = nullptr;
    HWND hBtnSave = nullptr;
    HWND hBtnClearLog = nullptr;

    HWND hEditLog = nullptr;
    HWND hLblStatus = nullptr;
    HWND hEditWlanIp = nullptr;
    std::wstring wlan_ip;

    // Threading & synchronization
    std::mutex cfg_mutex;
    AppConfig config;

    std::atomic<bool> running{true};
    std::atomic<bool> busy_op{false};
    std::mutex cv_mutex;
    std::condition_variable cv;
    std::thread monitor_thread;
};

AppState g_app;

inline int Dp(int px) {
    return MulDiv(px, static_cast<int>(g_app.dpi), 96);
}

using GetDpiForSystemFn = UINT(WINAPI*)();

UINT QuerySystemDpi() {
    wchar_t dpi_buf[16] = {0};
    DWORD dpi_len = GetEnvironmentVariableW(L"AUTOWIFI_FORCE_DPI", dpi_buf, 16);
    if (dpi_len > 0 && dpi_len < 16) {
        int forced = _wtoi(dpi_buf);
        if (forced >= 96 && forced <= 480) return static_cast<UINT>(forced);
    }
    static GetDpiForSystemFn fn = nullptr;
    static bool resolved = false;
    if (!resolved) {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        fn = user32 ? reinterpret_cast<GetDpiForSystemFn>(GetProcAddress(user32, "GetDpiForSystem")) : nullptr;
        resolved = true;
    }
    if (fn) {
        UINT d = fn();
        if (d >= 96) return d;
    }
    HDC hdc = GetDC(nullptr);
    int dpi = hdc ? GetDeviceCaps(hdc, LOGPIXELSX) : 96;
    if (hdc) ReleaseDC(nullptr, hdc);
    return dpi >= 96 ? static_cast<UINT>(dpi) : 96;
}

using GetDpiForWindowFn = UINT(WINAPI*)(HWND);

UINT QueryWindowDpi(HWND hwnd) {
    static GetDpiForWindowFn fn = nullptr;
    static bool resolved = false;
    if (!resolved) {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        fn = user32 ? reinterpret_cast<GetDpiForWindowFn>(GetProcAddress(user32, "GetDpiForWindow")) : nullptr;
        resolved = true;
    }
    if (fn) {
        UINT d = fn(hwnd);
        if (d >= 96) return d;
    }
    return QuerySystemDpi();
}

std::wstring RectToString(const RECT& r) {
    return L"(" + std::to_wstring(r.left) + L"," + std::to_wstring(r.top) + L"," +
           std::to_wstring(r.right) + L"," + std::to_wstring(r.bottom) + L")";
}

void PostLog(const std::wstring& msg) {
    utils::AppendLogLine(msg);
    if (!g_app.hWnd) return;
    std::wstring* heap_msg = new std::wstring(utils::CurrentTimeStr() + L" " + msg + L"\r\n");
    if (!PostMessageW(g_app.hWnd, WM_APP_LOG, 0, reinterpret_cast<LPARAM>(heap_msg))) {
        delete heap_msg;
    }
}

void PostStatus(const std::wstring& status_text) {
    if (!g_app.hWnd) return;
    std::wstring* heap_status = new std::wstring(status_text);
    if (!PostMessageW(g_app.hWnd, WM_APP_STATUS, 0, reinterpret_cast<LPARAM>(heap_status))) {
        delete heap_status;
    }
}

std::wstring GetControlText(HWND hCtrl) {
    int len = GetWindowTextLengthW(hCtrl);
    if (len <= 0) return L"";
    std::wstring s(len, L'\0');
    GetWindowTextW(hCtrl, &s[0], len + 1);
    return utils::Trim(s);
}

void RefreshWlanIpDisplay() {
    if (!g_app.hEditWlanIp) return;
    std::wstring ip = wifi::GetWlanIpAddress();
    g_app.wlan_ip = ip;
    std::wstring display = ip.empty() ? L"未获取到 IP" : ip;
    if (GetControlText(g_app.hEditWlanIp) != display) {
        SetWindowTextW(g_app.hEditWlanIp, display.c_str());
    }
}

bool CopyTextToClipboard(HWND hWnd, const std::wstring& text) {
    if (text.empty()) return false;
    if (!OpenClipboard(hWnd)) return false;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hMem) {
        CloseClipboard();
        return false;
    }
    void* p = GlobalLock(hMem);
    if (!p) {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    memcpy(p, text.c_str(), bytes);
    GlobalUnlock(hMem);
    if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    CloseClipboard();
    return true;
}

// 已保存的密码不在界面回显：密码框始终为空，用灰色提示区分是否已保存
void UpdatePasswordCue(bool has_saved) {
    if (!g_app.hEditPassword) return;
    SendMessageW(g_app.hEditPassword, EM_SETCUEBANNER, FALSE,
                 reinterpret_cast<LPARAM>(has_saved ? L"已保存密码（留空保持不变）" : L"请输入密码"));
}

// 密码写入配置后：清空输入框、恢复为隐藏字符、取消“显示密码”、更新提示
void MarkPasswordStoredInUi(bool has_saved) {
    if (!g_app.hEditPassword) return;
    SetWindowTextW(g_app.hEditPassword, L"");
    SendMessageW(g_app.hEditPassword, EM_SETPASSWORDCHAR, L'*', 0);
    if (g_app.hChkShowPwd) {
        SendMessageW(g_app.hChkShowPwd, BM_SETCHECK, BST_UNCHECKED, 0);
    }
    UpdatePasswordCue(has_saved);
}

void ReadConfigFromUi(AppConfig& cfg) {
    // Extract SSID (strip any signal/type suffix like "MyWiFi  (92% | 802.1X 企业认证)")
    std::wstring raw_ssid = GetControlText(g_app.hComboSsid);
    size_t suffix_pos = raw_ssid.rfind(L"  (");
    if (suffix_pos != std::wstring::npos && !raw_ssid.empty() && raw_ssid.back() == L')') {
        raw_ssid = raw_ssid.substr(0, suffix_pos);
    }
    cfg.ssid = raw_ssid;

    int mode_idx = (int)SendMessageW(g_app.hComboAuthMode, CB_GETCURSEL, 0, 0);
    if (mode_idx < 0 || mode_idx > 4) mode_idx = 0;
    cfg.auth_mode = static_cast<AuthMode>(mode_idx);

    cfg.username = GetControlText(g_app.hEditUsername);
    // 密码不回显：输入框为空时保持已保存的密码不变；输入了新内容才覆盖
    std::wstring pwd_input = GetControlText(g_app.hEditPassword);
    if (!pwd_input.empty()) {
        cfg.password = pwd_input;
    }
    cfg.domain_or_psk = GetControlText(g_app.hEditDomainOrPsk);

    cfg.portal_url = GetControlText(g_app.hEditPortalUrl);
    int method_idx = (int)SendMessageW(g_app.hComboPortalMethod, CB_GETCURSEL, 0, 0);
    if (method_idx < 0 || method_idx > 3) method_idx = static_cast<int>(PortalMethod::SANGFOR_RC4_POST);
    cfg.portal_method = static_cast<PortalMethod>(method_idx);

    cfg.portal_user_field = GetControlText(g_app.hEditUserField);
    if (cfg.portal_user_field.empty()) cfg.portal_user_field = L"userName";
    cfg.portal_pass_field = GetControlText(g_app.hEditPassField);
    if (cfg.portal_pass_field.empty()) cfg.portal_pass_field = L"pwd";
    cfg.portal_extra_params = GetControlText(g_app.hEditExtraParams);

    cfg.auto_connect = (SendMessageW(g_app.hChkAutoConnect, BM_GETCHECK, 0, 0) == BST_CHECKED);
    std::wstring interval_str = GetControlText(g_app.hEditInterval);
    int interval = _wtoi(interval_str.c_str());
    if (interval < 3) interval = 3;
    if (interval > 3600) interval = 3600;
    cfg.check_interval_sec = interval;

    cfg.auto_start = (SendMessageW(g_app.hChkAutoStart, BM_GETCHECK, 0, 0) == BST_CHECKED);
}

void UpdateControlStatesByAuthMode() {
    int mode_idx = (int)SendMessageW(g_app.hComboAuthMode, CB_GETCURSEL, 0, 0);
    AuthMode mode = static_cast<AuthMode>(mode_idx >= 0 ? mode_idx : 0);

    bool need_portal = (mode == AuthMode::PORTAL_OPEN ||
                        mode == AuthMode::PORTAL_PSK ||
                        mode == AuthMode::ENT_PLUS_PORTAL);

    if (mode == AuthMode::NONE) {
        SetWindowTextW(g_app.hLblDomainOrPsk, L"Wi-Fi密码(选填):");
        EnableWindow(g_app.hEditDomainOrPsk, TRUE);
    } else if (mode == AuthMode::PORTAL_PSK) {
        SetWindowTextW(g_app.hLblDomainOrPsk, L"Wi-Fi连接密码:");
        EnableWindow(g_app.hEditDomainOrPsk, TRUE);
    } else if (mode == AuthMode::PORTAL_OPEN) {
        SetWindowTextW(g_app.hLblDomainOrPsk, L"域 / 附加项:");
        EnableWindow(g_app.hEditDomainOrPsk, FALSE);
    } else {
        SetWindowTextW(g_app.hLblDomainOrPsk, L"认证域(选填):");
        EnableWindow(g_app.hEditDomainOrPsk, TRUE);
    }

    EnableWindow(g_app.hEditPortalUrl, need_portal ? TRUE : FALSE);
    EnableWindow(g_app.hComboPortalMethod, need_portal ? TRUE : FALSE);
    EnableWindow(g_app.hEditUserField, need_portal ? TRUE : FALSE);
    EnableWindow(g_app.hEditPassField, need_portal ? TRUE : FALSE);
    EnableWindow(g_app.hEditExtraParams, need_portal ? TRUE : FALSE);
}

void ApplyConfigToUi(const AppConfig& cfg) {
    SetWindowTextW(g_app.hComboSsid, cfg.ssid.c_str());
    SendMessageW(g_app.hComboAuthMode, CB_SETCURSEL, static_cast<WPARAM>(cfg.auth_mode), 0);
    SetWindowTextW(g_app.hEditUsername, cfg.username.c_str());
    // 已保存密码绝不回显到界面，仅通过提示表明配置中存在密码
    MarkPasswordStoredInUi(!cfg.password.empty());
    SetWindowTextW(g_app.hEditDomainOrPsk, cfg.domain_or_psk.c_str());

    SetWindowTextW(g_app.hEditPortalUrl, cfg.portal_url.c_str());
    SendMessageW(g_app.hComboPortalMethod, CB_SETCURSEL, static_cast<WPARAM>(cfg.portal_method), 0);
    SetWindowTextW(g_app.hEditUserField, cfg.portal_user_field.c_str());
    SetWindowTextW(g_app.hEditPassField, cfg.portal_pass_field.c_str());
    SetWindowTextW(g_app.hEditExtraParams, cfg.portal_extra_params.c_str());

    SendMessageW(g_app.hChkAutoConnect, BM_SETCHECK, cfg.auto_connect ? BST_CHECKED : BST_UNCHECKED, 0);
    SetWindowTextW(g_app.hEditInterval, std::to_wstring(cfg.check_interval_sec).c_str());
    SendMessageW(g_app.hChkAutoStart, BM_SETCHECK, cfg.auto_start ? BST_CHECKED : BST_UNCHECKED, 0);

    UpdateControlStatesByAuthMode();
}

// Perform full connection & authentication flow given an AppConfig
bool ExecuteConnectAndAuth(const AppConfig& cfg, bool is_auto_check) {
    if (cfg.ssid.empty()) {
        if (!is_auto_check) PostLog(L"[错误] 请先选择或输入目标 Wi-Fi 名称 (SSID)");
        return false;
    }

    WifiConnectionState wifi_st = wifi::GetConnectionState();
    bool already_on_ssid = (wifi_st.is_connected && wifi_st.current_ssid == cfg.ssid);
    bool no_auth = (cfg.auth_mode == AuthMode::NONE);

    // Check internet state if already connected to target SSID
    std::wstring redirect_url;
    if (already_on_ssid) {
        if (no_auth) {
            PostStatus(L"状态: 已连接 [" + cfg.ssid + L"] (信号 " +
                       std::to_wstring(wifi_st.signal_quality) + L"%) | 无认证模式");
            if (!is_auto_check) {
                PostLog(L"[正常] 当前已连接至 [" + cfg.ssid + L"]（无认证模式，仅保持 Wi-Fi 连接）");
            }
            return true;
        }
        NetStatus net = portal::CheckInternetState(redirect_url);
        if (net == NetStatus::ONLINE) {
            std::wstring status_msg = L"状态: 已连接 [" + cfg.ssid + L"] (信号 " +
                                      std::to_wstring(wifi_st.signal_quality) + L"%) | 互联网正常";
            PostStatus(status_msg);
            if (!is_auto_check) {
                PostLog(L"[正常] 当前已连接至 [" + cfg.ssid + L"] 且外网访问正常");
            }
            return true;
        }
        if (is_auto_check) {
            PostLog(L"[检测] 热点 [" + cfg.ssid + L"] 已连接，但外网未认证或掉线，开始自动认证...");
        }
    } else {
        // Step 1: Connect Wi-Fi layer
        PostStatus(L"状态: 正在连接 Wi-Fi [" + cfg.ssid + L"] ...");
        PostLog(L"[连接] 正在发起 Wi-Fi 连接: [" + cfg.ssid + L"]");

        std::wstring wifi_msg;
        bool wifi_ok = false;
        if (cfg.auth_mode == AuthMode::WPA2_ENT_PEAP || cfg.auth_mode == AuthMode::ENT_PLUS_PORTAL) {
            wifi_ok = wifi::ConnectEnterprise8021X(cfg.ssid, cfg.username, cfg.password,
                                                   cfg.domain_or_psk, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::PORTAL_OPEN) {
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, L"", true, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::PORTAL_PSK) {
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, cfg.domain_or_psk, false, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::NONE) {
            bool is_open = cfg.domain_or_psk.empty();
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, is_open ? L"" : cfg.domain_or_psk, is_open, wifi_msg);
        }

        PostLog(std::wstring(wifi_ok ? L"[成功] " : L"[失败] ") + wifi_msg);
        if (!wifi_ok) {
            PostStatus(L"状态: Wi-Fi 连接失败 - " + wifi_msg);
            return false;
        }
    }

    // 无认证模式：只保持 Wi-Fi 连接，不做外网探测与 Portal 认证
    if (no_auth) {
        PostStatus(L"状态: 已连接 [" + cfg.ssid + L"] | 无认证模式（仅保持 Wi-Fi 连接）");
        PostLog(L"[完成] 无认证模式：已关联 Wi-Fi，不进行认证处理");
        return true;
    }

    // Step 2: Check internet & perform Portal authentication if required
    bool need_portal = (cfg.auth_mode == AuthMode::PORTAL_OPEN ||
                        cfg.auth_mode == AuthMode::PORTAL_PSK ||
                        cfg.auth_mode == AuthMode::ENT_PLUS_PORTAL);

    NetStatus net_after = portal::CheckInternetState(redirect_url);
    if (net_after == NetStatus::ONLINE && (!need_portal || cfg.portal_url.empty())) {
        PostStatus(L"状态: 已连接 [" + cfg.ssid + L"] | 互联网已连通");
        PostLog(L"[完成] 网络已连通，无需额外网页认证");
        return true;
    }

    if (need_portal || net_after == NetStatus::CAPTIVE_PORTAL) {
        if (!redirect_url.empty()) {
            PostLog(L"[探测] 检测到 Captive Portal 重定向地址: " + redirect_url);
        }
        PostStatus(L"状态: 正在提交网页 Portal 账号密码认证...");
        PostLog(L"[认证] 正在以账号 [" + cfg.username + L"] 登录网页 Portal...");

        std::wstring portal_msg;
        bool portal_ok = portal::LoginCaptivePortal(cfg, redirect_url, portal_msg);
        PostLog(std::wstring(portal_ok ? L"[成功] " : L"[提示] ") + portal_msg);

        if (portal_ok) {
            PostStatus(L"状态: 已连接 [" + cfg.ssid + L"] | Portal 认证通过，外网正常");
            return true;
        } else {
            PostStatus(L"状态: 已关联 [" + cfg.ssid + L"] | Portal 认证未通过");
            return false;
        }
    }

    PostStatus(L"状态: 已连接 [" + cfg.ssid + L"]");
    return true;
}

void StartAsyncScan() {
    EnableWindow(g_app.hBtnScan, FALSE);
    PostLog(L"[扫描] 正在扫描周围无线网络...");
    std::thread([]() {
        auto list = wifi::ScanNetworks(true);
        auto* heap_list = new std::vector<WifiNetworkInfo>(std::move(list));
        if (!PostMessageW(g_app.hWnd, WM_APP_SCAN_DONE, 0, reinterpret_cast<LPARAM>(heap_list))) {
            delete heap_list;
        }
    }).detach();
}

void StartAsyncConnect() {
    if (g_app.busy_op.exchange(true)) {
        PostLog(L"[提示] 已有连接任务正在执行中，请稍候...");
        return;
    }
    EnableWindow(g_app.hBtnConnect, FALSE);

    AppConfig snap;
    {
        std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
        ReadConfigFromUi(g_app.config);
        snap = g_app.config;
    }
    // 密码已写入配置（或已有保存的密码），输入框立即清空不再显示
    MarkPasswordStoredInUi(!snap.password.empty());
    utils::AppendLogLine(L"[连接] 准备在后台保存配置并发起连接");

    std::thread([snap]() {
        utils::AppendLogLine(L"[连接] 后台保存配置开始");
        config::SaveConfig(snap);
        utils::AppendLogLine(L"[连接] 后台保存配置完成，开始连接认证流程");
        ExecuteConnectAndAuth(snap, false);
        g_app.busy_op = false;
        PostMessageW(g_app.hWnd, WM_APP_OP_DONE, 0, 0);
    }).detach();
}

void StartAsyncDisconnect() {
    if (g_app.busy_op.exchange(true)) return;
    std::thread([]() {
        // Temporarily pause auto-connect so user manual disconnect isn't immediately overridden
        std::wstring msg;
        bool ok = wifi::Disconnect(msg);
        PostLog(std::wstring(ok ? L"[断开] " : L"[错误] ") + msg);
        PostStatus(L"状态: 已手动断开 Wi-Fi 连接");
        g_app.busy_op = false;
        PostMessageW(g_app.hWnd, WM_APP_OP_DONE, 0, 0);
    }).detach();
}

void StartAsyncTestNet() {
    std::thread([]() {
        WifiConnectionState st = wifi::GetConnectionState();
        if (!st.has_adapter) {
            PostLog(L"[检测] 未检测到无线网卡");
            PostStatus(L"状态: 未检测到无线网卡");
            return;
        }
        if (!st.is_connected) {
            PostLog(L"[检测] 网卡 [" + st.adapter_name + L"] 当前未连接任何 Wi-Fi");
            PostStatus(L"状态: 未连接 Wi-Fi");
            return;
        }
        std::wstring redirect_url;
        NetStatus net = portal::CheckInternetState(redirect_url);
        if (net == NetStatus::ONLINE) {
            PostLog(L"[检测] 当前连接 [" + st.current_ssid + L"] (信号 " +
                    std::to_wstring(st.signal_quality) + L"%) -> 外网访问正常");
            PostStatus(L"状态: 已连接 [" + st.current_ssid + L"] | 互联网正常");
        } else if (net == NetStatus::CAPTIVE_PORTAL) {
            PostLog(L"[检测] 当前连接 [" + st.current_ssid + L"] -> 需要网页 Portal 认证 (重定向: " +
                    (redirect_url.empty() ? L"未知" : redirect_url) + L")");
            PostStatus(L"状态: 已连接 [" + st.current_ssid + L"] | 等待网页认证");
        } else {
            PostLog(L"[检测] 当前连接 [" + st.current_ssid + L"] -> 无法访问外网");
            PostStatus(L"状态: 已连接 [" + st.current_ssid + L"] | 无互联网连接");
        }
    }).detach();
}

void MonitorLoop() {
    while (g_app.running) {
        int wait_sec = 15;
        bool auto_enabled = false;
        AppConfig snap;
        {
            std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
            snap = g_app.config;
            wait_sec = snap.check_interval_sec;
            auto_enabled = snap.auto_connect;
        }
        if (wait_sec < 3) wait_sec = 3;

        std::unique_lock<std::mutex> ulk(g_app.cv_mutex);
        g_app.cv.wait_for(ulk, std::chrono::seconds(wait_sec), []() { return !g_app.running.load(); });
        if (!g_app.running) break;

        if (auto_enabled && !snap.ssid.empty() && !g_app.busy_op.exchange(true)) {
            ExecuteConnectAndAuth(snap, true);
            g_app.busy_op = false;
        }
    }
}

void InitTrayIcon(HWND hWnd) {
    g_app.nid.cbSize = sizeof(NOTIFYICONDATAW);
    g_app.nid.hWnd = hWnd;
    g_app.nid.uID = 1;
    g_app.nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_app.nid.uCallbackMessage = WM_TRAYICON;
    g_app.nid.hIcon = LoadIconW(g_app.hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
    if (!g_app.nid.hIcon) {
        g_app.nid.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    }
    wcscpy_s(g_app.nid.szTip, L"AutoWiFi - 自动认证守护中");
    g_app.tray_added = (Shell_NotifyIconW(NIM_ADD, &g_app.nid) != FALSE);
}

void ShowTrayBalloon(const wchar_t* title, const wchar_t* msg) {
    if (!g_app.tray_added) return;
    g_app.nid.uFlags = NIF_INFO;
    wcscpy_s(g_app.nid.szInfoTitle, title);
    wcscpy_s(g_app.nid.szInfo, msg);
    g_app.nid.dwInfoFlags = NIIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &g_app.nid);
}

void RemoveTrayIcon() {
    if (g_app.tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &g_app.nid);
        g_app.tray_added = false;
    }
}

void ShowTrayContextMenu(HWND hWnd) {
    POINT pt;
    GetCursorPos(&pt);
    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, IDM_TRAY_OPEN, L"打开主界面");
    AppendMenuW(hMenu, MF_STRING, IDM_TRAY_CONNECT, L"立即重连并认证");

    bool auto_conn = false;
    {
        std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
        auto_conn = g_app.config.auto_connect;
    }
    AppendMenuW(hMenu, MF_STRING | (auto_conn ? MF_CHECKED : MF_UNCHECKED),
                IDM_TRAY_TOGGLE_AUTO, L"启用断线自动重连");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hMenu, MF_STRING, IDM_TRAY_EXIT, L"退出程序");

    SetForegroundWindow(hWnd);
    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, nullptr);
    DestroyMenu(hMenu);
}

HWND CreateCtrl(const wchar_t* cls, const wchar_t* text, DWORD style,
                int x, int y, int w, int h, HWND parent, int id, DWORD ex_style = 0) {
    HWND ctrl = CreateWindowExW(ex_style, cls, text, style | WS_CHILD | WS_VISIBLE,
                                Dp(x), Dp(y), Dp(w), Dp(h), parent,
                                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                g_app.hInst, nullptr);
    if (ctrl) {
        g_app.child_windows.push_back(ctrl);
        if (g_app.hFont) {
            SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.hFont), TRUE);
        }
    }
    return ctrl;
}

void MoveCtrl(HWND ctrl, int x, int y, int w, int h) {
    if (ctrl) {
        MoveWindow(ctrl, Dp(x), Dp(y), Dp(w), Dp(h), TRUE);
    }
}

void CreateGuiControls(HWND hWnd) {
    g_app.hFont = CreateFontW(-Dp(14), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
    g_app.hBoldFont = CreateFontW(-Dp(14), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");

    // Group 1: Wi-Fi & Account Credentials
    CreateCtrl(L"BUTTON", L"1. Wi-Fi 与账号认证设置", BS_GROUPBOX, 14, 10, 552, 182, hWnd, 0);

    CreateCtrl(L"STATIC", L"目标 Wi-Fi (SSID):", 0, 28, 36, 115, 22, hWnd, 0);
    g_app.hComboSsid = CreateCtrl(L"COMBOBOX", L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL | WS_TABSTOP,
                                  148, 33, 315, 220, hWnd, IDC_COMBO_SSID);
    g_app.hBtnScan = CreateCtrl(L"BUTTON", L"刷新扫描", BS_PUSHBUTTON | WS_TABSTOP,
                                472, 32, 80, 26, hWnd, IDC_BTN_SCAN);

    CreateCtrl(L"STATIC", L"认证方式:", 0, 28, 68, 115, 22, hWnd, 0);
    g_app.hComboAuthMode = CreateCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                                      148, 65, 404, 160, hWnd, IDC_COMBO_AUTH_MODE);
    SendMessageW(g_app.hComboAuthMode, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"802.1X 企业级认证 (PEAP-MSCHAPv2 账号密码连接)"));
    SendMessageW(g_app.hComboAuthMode, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"网页 Portal 认证 (开放热点 + 网页账号密码登录)"));
    SendMessageW(g_app.hComboAuthMode, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"网页 Portal 认证 (WPA2密码连接 + 网页账号密码登录)"));
    SendMessageW(g_app.hComboAuthMode, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"双重认证 (802.1X 企业认证 + 网页 Portal 登录)"));
    SendMessageW(g_app.hComboAuthMode, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"无认证 (仅保持 Wi-Fi 连接，不处理认证)"));

    CreateCtrl(L"STATIC", L"登录账号:", 0, 28, 100, 115, 22, hWnd, 0);
    g_app.hEditUsername = CreateCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
                                     148, 97, 404, 24, hWnd, IDC_EDIT_USERNAME, WS_EX_CLIENTEDGE);

    CreateCtrl(L"STATIC", L"登录密码:", 0, 28, 132, 115, 22, hWnd, 0);
    g_app.hEditPassword = CreateCtrl(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP,
                                     148, 129, 250, 24, hWnd, IDC_EDIT_PASSWORD, WS_EX_CLIENTEDGE);
    g_app.hChkShowPwd = CreateCtrl(L"BUTTON", L"显示密码", BS_AUTOCHECKBOX | WS_TABSTOP,
                                   404, 131, 76, 22, hWnd, IDC_CHK_SHOW_PWD);
    CreateCtrl(L"BUTTON", L"清除密码", BS_PUSHBUTTON | WS_TABSTOP,
               484, 128, 70, 26, hWnd, IDC_BTN_CLEAR_PWD);

    g_app.hLblDomainOrPsk = CreateCtrl(L"STATIC", L"认证域(选填):", 0, 28, 164, 115, 22, hWnd, IDC_LBL_DOMAIN_OR_PSK);
    g_app.hEditDomainOrPsk = CreateCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
                                        148, 161, 404, 24, hWnd, IDC_EDIT_DOMAIN_OR_PSK, WS_EX_CLIENTEDGE);

    // Group 2: Captive Portal Settings
    CreateCtrl(L"BUTTON", L"2. 网页 Captive Portal 参数配置 (仅网页认证模式启用)", BS_GROUPBOX, 14, 200, 552, 146, hWnd, 0);

    CreateCtrl(L"STATIC", L"Portal 登录URL:", 0, 28, 226, 115, 22, hWnd, 0);
    g_app.hEditPortalUrl = CreateCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
                                      148, 223, 404, 24, hWnd, IDC_EDIT_PORTAL_URL, WS_EX_CLIENTEDGE);
    SendMessageW(g_app.hEditPortalUrl, EM_SETCUEBANNER, FALSE,
                 reinterpret_cast<LPARAM>(L"留空则自动探测重定向地址，或填如 http://10.10.10.1/login"));

    CreateCtrl(L"STATIC", L"HTTP 请求方式:", 0, 28, 258, 115, 22, hWnd, 0);
    g_app.hComboPortalMethod = CreateCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP,
                                          148, 255, 165, 120, hWnd, IDC_COMBO_PORTAL_METHOD);
    SendMessageW(g_app.hComboPortalMethod, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"POST 表单 (url)"));
    SendMessageW(g_app.hComboPortalMethod, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"POST JSON"));
    SendMessageW(g_app.hComboPortalMethod, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"GET 查询参数"));
    SendMessageW(g_app.hComboPortalMethod, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"POST 表单(深信服)"));

    CreateCtrl(L"STATIC", L"账号字段:", 0, 292, 258, 66, 22, hWnd, 0);
    g_app.hEditUserField = CreateCtrl(L"EDIT", L"userName", ES_AUTOHSCROLL | WS_TABSTOP,
                                      360, 255, 72, 24, hWnd, IDC_EDIT_USER_FIELD, WS_EX_CLIENTEDGE);
    CreateCtrl(L"STATIC", L"密码字段:", 0, 438, 258, 66, 22, hWnd, 0);
    g_app.hEditPassField = CreateCtrl(L"EDIT", L"pwd", ES_AUTOHSCROLL | WS_TABSTOP,
                                      505, 255, 47, 24, hWnd, IDC_EDIT_PASS_FIELD, WS_EX_CLIENTEDGE);
    // Adjust field widths cleanly (scaled by DPI)
    MoveCtrl(g_app.hComboPortalMethod, 148, 255, 140, 140);
    MoveCtrl(g_app.hEditUserField, 360, 255, 72, 24);
    MoveCtrl(g_app.hEditPassField, 505, 255, 47, 24);

    CreateCtrl(L"STATIC", L"附加请求参数:", 0, 28, 290, 115, 22, hWnd, 0);
    g_app.hEditExtraParams = CreateCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
                                        148, 287, 404, 24, hWnd, IDC_EDIT_EXTRA_PARAMS, WS_EX_CLIENTEDGE);
    SendMessageW(g_app.hEditExtraParams, EM_SETCUEBANNER, FALSE,
                 reinterpret_cast<LPARAM>(L"选填，例如: ac_id=1&0MKKey=123456"));

    CreateCtrl(L"STATIC", L"提示: URL/附加参数支持 {username}、{password}；密码 DPAPI 加密保存。",
               0, 28, 318, 524, 20, hWnd, 0);

    // Group 3: Automation & Tray Settings
    CreateCtrl(L"BUTTON", L"3. 自动化与守护设置", BS_GROUPBOX, 14, 354, 552, 60, hWnd, 0);

    g_app.hChkAutoConnect = CreateCtrl(L"BUTTON", L"启用断线/掉线自动重连", BS_AUTOCHECKBOX | WS_TABSTOP,
                                       28, 378, 175, 24, hWnd, IDC_CHK_AUTO_CONNECT);
    CreateCtrl(L"STATIC", L"检测间隔(秒):", 0, 212, 381, 88, 22, hWnd, 0);
    g_app.hEditInterval = CreateCtrl(L"EDIT", L"15", ES_NUMBER | ES_CENTER | WS_TABSTOP,
                                     302, 378, 48, 24, hWnd, IDC_EDIT_INTERVAL, WS_EX_CLIENTEDGE);
    g_app.hChkAutoStart = CreateCtrl(L"BUTTON", L"开机自动启动 (驻留托盘)", BS_AUTOCHECKBOX | WS_TABSTOP,
                                     360, 378, 196, 24, hWnd, IDC_CHK_AUTO_START);

    // Action Buttons
    g_app.hBtnConnect = CreateCtrl(L"BUTTON", L"立即连接并认证", BS_DEFPUSHBUTTON | WS_TABSTOP,
                                   14, 424, 132, 34, hWnd, IDC_BTN_CONNECT);
    if (g_app.hBoldFont) {
        SendMessageW(g_app.hBtnConnect, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.hBoldFont), TRUE);
    }
    g_app.hBtnDisconnect = CreateCtrl(L"BUTTON", L"断开连接", BS_PUSHBUTTON | WS_TABSTOP,
                                      156, 424, 96, 34, hWnd, IDC_BTN_DISCONNECT);
    g_app.hBtnTestNet = CreateCtrl(L"BUTTON", L"检测网络状态", BS_PUSHBUTTON | WS_TABSTOP,
                                   262, 424, 108, 34, hWnd, IDC_BTN_TEST_NET);
    g_app.hBtnSave = CreateCtrl(L"BUTTON", L"保存配置", BS_PUSHBUTTON | WS_TABSTOP,
                                380, 424, 92, 34, hWnd, IDC_BTN_SAVE);
    g_app.hBtnClearLog = CreateCtrl(L"BUTTON", L"清空日志", BS_PUSHBUTTON | WS_TABSTOP,
                                    482, 424, 84, 34, hWnd, IDC_BTN_CLEAR_LOG);

    // WLAN IP row with copy button
    CreateCtrl(L"STATIC", L"WLAN IP:", 0, 16, 472, 68, 22, hWnd, 0);
    g_app.hEditWlanIp = CreateCtrl(L"EDIT", L"未获取到 IP", ES_READONLY | ES_AUTOHSCROLL | WS_TABSTOP,
                                   88, 468, 360, 24, hWnd, IDC_EDIT_WLAN_IP, WS_EX_CLIENTEDGE);
    CreateCtrl(L"BUTTON", L"复制 IP", BS_PUSHBUTTON | WS_TABSTOP,
               458, 467, 92, 26, hWnd, IDC_BTN_COPY_IP);

    // Log Output
    CreateCtrl(L"BUTTON", L"运行日志", BS_GROUPBOX, 14, 500, 552, 156, hWnd, 0);
    g_app.hEditLog = CreateCtrl(L"EDIT", L"",
                                ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                                24, 522, 532, 124, hWnd, IDC_EDIT_LOG, WS_EX_CLIENTEDGE);

    // Status bar label
    g_app.hLblStatus = CreateCtrl(L"STATIC", L"状态: 就绪", SS_LEFTNOWORDWRAP,
                                  16, 664, 548, 22, hWnd, IDC_LBL_STATUS);
}

void CollectComboItems(HWND hCombo, std::vector<std::wstring>& items) {
    if (!hCombo) return;
    int count = static_cast<int>(SendMessageW(hCombo, CB_GETCOUNT, 0, 0));
    for (int i = 0; i < count; ++i) {
        int len = static_cast<int>(SendMessageW(hCombo, CB_GETLBTEXTLEN, i, 0));
        if (len <= 0) continue;
        std::wstring s(static_cast<size_t>(len) + 1, L'\0');
        SendMessageW(hCombo, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(&s[0]));
        s.resize(static_cast<size_t>(len));
        items.push_back(s);
    }
}

// 重建全部子控件以适配新的 DPI（保留当前输入、SSID 列表、日志与状态文字）
void RelayoutControlsForDpi(HWND hWnd) {
    AppConfig cur;
    ReadConfigFromUi(cur);
    // 区分“用户正在输入的新密码”和“已保存密码”：已保存密码只用于提示，不回填
    bool had_typed_pwd = !cur.password.empty();
    if (!had_typed_pwd) {
        std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
        cur.password = g_app.config.password;
    }

    std::wstring log_text;
    if (g_app.hEditLog) {
        int len = GetWindowTextLengthW(g_app.hEditLog);
        if (len > 0) {
            log_text.resize(static_cast<size_t>(len) + 1);
            GetWindowTextW(g_app.hEditLog, &log_text[0], len + 1);
            log_text.resize(static_cast<size_t>(len));
        }
    }
    std::wstring status_text = g_app.hLblStatus ? GetControlText(g_app.hLblStatus) : L"";
    std::vector<std::wstring> ssid_items;
    CollectComboItems(g_app.hComboSsid, ssid_items);

    for (HWND ctrl : g_app.child_windows) {
        if (ctrl && IsWindow(ctrl)) {
            DestroyWindow(ctrl);
        }
    }
    g_app.child_windows.clear();
    if (g_app.hFont) {
        DeleteObject(g_app.hFont);
        g_app.hFont = nullptr;
    }
    if (g_app.hBoldFont) {
        DeleteObject(g_app.hBoldFont);
        g_app.hBoldFont = nullptr;
    }

    CreateGuiControls(hWnd);

    for (const auto& item : ssid_items) {
        SendMessageW(g_app.hComboSsid, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item.c_str()));
    }
    ApplyConfigToUi(cur);
    if (had_typed_pwd) {
        // 保留用户尚未保存的新输入（界面显示为掩码）
        SetWindowTextW(g_app.hEditPassword, cur.password.c_str());
    }
    if (!log_text.empty()) {
        SetWindowTextW(g_app.hEditLog, log_text.c_str());
    }
    if (!status_text.empty()) {
        SetWindowTextW(g_app.hLblStatus, status_text.c_str());
    }
    RefreshWlanIpDisplay();
    InvalidateRect(hWnd, nullptr, TRUE);
}

LRESULT CALLBACK MainWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            g_app.hWnd = hWnd;
            CreateGuiControls(hWnd);
            InitTrayIcon(hWnd);
            RefreshWlanIpDisplay();
            SetTimer(hWnd, 1, 3000, nullptr);
            return 0;

        case WM_TIMER:
            if (wParam == 1) {
                RefreshWlanIpDisplay();
            }
            return 0;

        case WM_GETDPISCALEDSIZE: {
            UINT new_dpi = static_cast<UINT>(wParam);
            if (new_dpi < 96) new_dpi = 96;
            SIZE* size = reinterpret_cast<SIZE*>(lParam);
            if (size) {
                size->cx = MulDiv(kDesignWidth, static_cast<int>(new_dpi), 96);
                size->cy = MulDiv(kDesignHeight, static_cast<int>(new_dpi), 96);
            }
            utils::AppendLogLine(L"[DPI] WM_GETDPISCALEDSIZE new_dpi=" + std::to_wstring(new_dpi) +
                                 L" -> " + std::to_wstring(size ? size->cx : 0) + L"x" +
                                 std::to_wstring(size ? size->cy : 0));
            return TRUE;
        }

        case WM_DPICHANGED: {
            UINT new_dpi = HIWORD(wParam);
            if (new_dpi < 96) new_dpi = 96;
            RECT* suggested = reinterpret_cast<RECT*>(lParam);
            int new_w = MulDiv(kDesignWidth, static_cast<int>(new_dpi), 96);
            int new_h = MulDiv(kDesignHeight, static_cast<int>(new_dpi), 96);
            int nx = 0;
            int ny = 0;
            if (suggested) {
                nx = (suggested->left + suggested->right) / 2 - new_w / 2;
                ny = (suggested->top + suggested->bottom) / 2 - new_h / 2;
            }
            utils::AppendLogLine(L"[DPI] WM_DPICHANGED old_dpi=" + std::to_wstring(g_app.dpi) +
                                 L" new_dpi=" + std::to_wstring(new_dpi) +
                                 L" wParam=" + std::to_wstring(static_cast<unsigned long long>(wParam)) +
                                 (suggested ? (L" suggested=" + RectToString(*suggested)) : L" suggested=null") +
                                 L" target=" + std::to_wstring(new_w) + L"x" + std::to_wstring(new_h));
            SetWindowPos(hWnd, nullptr, nx, ny, new_w, new_h, SWP_NOZORDER | SWP_NOACTIVATE);
            if (new_dpi != g_app.dpi) {
                g_app.dpi = new_dpi;
                RelayoutControlsForDpi(hWnd);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);

            if (id == IDC_COMBO_AUTH_MODE && code == CBN_SELCHANGE) {
                UpdateControlStatesByAuthMode();
                return 0;
            }
            if (id == IDC_CHK_SHOW_PWD && code == BN_CLICKED) {
                bool show = (SendMessageW(g_app.hChkShowPwd, BM_GETCHECK, 0, 0) == BST_CHECKED);
                SendMessageW(g_app.hEditPassword, EM_SETPASSWORDCHAR, show ? 0 : L'*', 0);
                InvalidateRect(g_app.hEditPassword, nullptr, TRUE);
                return 0;
            }
            if (id == IDC_BTN_SCAN && code == BN_CLICKED) {
                StartAsyncScan();
                return 0;
            }
            if (id == IDC_BTN_CONNECT && code == BN_CLICKED) {
                StartAsyncConnect();
                return 0;
            }
            if (id == IDC_BTN_DISCONNECT && code == BN_CLICKED) {
                StartAsyncDisconnect();
                return 0;
            }
            if (id == IDC_BTN_TEST_NET && code == BN_CLICKED) {
                StartAsyncTestNet();
                return 0;
            }
            if (id == IDC_BTN_SAVE && code == BN_CLICKED) {
                AppConfig snap;
                {
                    std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
                    ReadConfigFromUi(g_app.config);
                    snap = g_app.config;
                }
                MarkPasswordStoredInUi(!snap.password.empty());
                g_app.cv.notify_all();
                std::thread([snap]() {
                    config::SaveConfig(snap);
                    PostLog(L"[配置] 已加密保存至: " + config::GetConfigFilePath());
                }).detach();
                return 0;
            }
            if (id == IDC_BTN_CLEAR_PWD && code == BN_CLICKED) {
                AppConfig snap;
                {
                    std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
                    ReadConfigFromUi(g_app.config);
                    g_app.config.password.clear();
                    snap = g_app.config;
                    MarkPasswordStoredInUi(false);
                }
                std::thread([snap]() {
                    config::SaveConfig(snap);
                    PostLog(L"[配置] 已清除保存的密码并更新配置文件");
                }).detach();
                return 0;
            }
            if (id == IDC_BTN_COPY_IP && code == BN_CLICKED) {
                std::wstring ip = g_app.wlan_ip;
                if (ip.empty()) {
                    PostLog(L"[提示] 当前未获取到 WLAN IP，无法复制");
                } else if (CopyTextToClipboard(hWnd, ip)) {
                    PostLog(L"[复制] 已复制 WLAN IP: " + ip);
                } else {
                    PostLog(L"[错误] 复制 WLAN IP 到剪贴板失败");
                }
                return 0;
            }
            if (id == IDC_BTN_CLEAR_LOG && code == BN_CLICKED) {
                SetWindowTextW(g_app.hEditLog, L"");
                return 0;
            }

            // Tray Menu Commands
            if (id == IDM_TRAY_OPEN) {
                ShowWindow(hWnd, SW_SHOW);
                ShowWindow(hWnd, SW_RESTORE);
                SetForegroundWindow(hWnd);
                return 0;
            }
            if (id == IDM_TRAY_CONNECT) {
                StartAsyncConnect();
                return 0;
            }
            if (id == IDM_TRAY_TOGGLE_AUTO) {
                bool new_state = false;
                AppConfig snap;
                {
                    std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
                    g_app.config.auto_connect = !g_app.config.auto_connect;
                    new_state = g_app.config.auto_connect;
                    SendMessageW(g_app.hChkAutoConnect, BM_SETCHECK,
                                 new_state ? BST_CHECKED : BST_UNCHECKED, 0);
                    snap = g_app.config;
                }
                g_app.cv.notify_all();
                std::thread([snap]() { config::SaveConfig(snap); }).detach();
                PostLog(new_state ? L"[设置] 已开启断线自动重连" : L"[设置] 已暂停断线自动重连");
                return 0;
            }
            if (id == IDM_TRAY_EXIT) {
                DestroyWindow(hWnd);
                return 0;
            }
            break;
        }

        case WM_APP_LOG: {
            std::wstring* pMsg = reinterpret_cast<std::wstring*>(lParam);
            if (pMsg) {
                int len = GetWindowTextLengthW(g_app.hEditLog);
                if (len > 24000) {
                    SetWindowTextW(g_app.hEditLog, L"");
                    len = 0;
                }
                SendMessageW(g_app.hEditLog, EM_SETSEL, len, len);
                SendMessageW(g_app.hEditLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(pMsg->c_str()));
                delete pMsg;
            }
            return 0;
        }

        case WM_APP_STATUS: {
            std::wstring* pSt = reinterpret_cast<std::wstring*>(lParam);
            if (pSt) {
                SetWindowTextW(g_app.hLblStatus, pSt->c_str());
                if (g_app.tray_added) {
                    g_app.nid.uFlags = NIF_TIP;
                    std::wstring tip = L"AutoWiFi - " + *pSt;
                    if (tip.size() >= 127) tip.resize(126);
                    wcscpy_s(g_app.nid.szTip, tip.c_str());
                    Shell_NotifyIconW(NIM_MODIFY, &g_app.nid);
                }
                delete pSt;
            }
            return 0;
        }

        case WM_APP_SCAN_DONE: {
            EnableWindow(g_app.hBtnScan, TRUE);
            auto* pList = reinterpret_cast<std::vector<WifiNetworkInfo>*>(lParam);
            if (pList) {
                std::wstring current_text = GetControlText(g_app.hComboSsid);
                SendMessageW(g_app.hComboSsid, CB_RESETCONTENT, 0, 0);
                for (const auto& item : *pList) {
                    std::wstring label = item.ssid + L"  (" + std::to_wstring(item.signal_quality) +
                                         L"% | " + item.auth_desc + L")";
                    SendMessageW(g_app.hComboSsid, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
                }
                if (!current_text.empty()) {
                    SetWindowTextW(g_app.hComboSsid, current_text.c_str());
                } else if (!pList->empty()) {
                    SetWindowTextW(g_app.hComboSsid, (*pList)[0].ssid.c_str());
                }
                PostLog(L"[扫描] 扫描完成，共发现 " + std::to_wstring(pList->size()) + L" 个无线网络");
                delete pList;
            }
            RefreshWlanIpDisplay();
            return 0;
        }

        case WM_APP_OP_DONE: {
            EnableWindow(g_app.hBtnConnect, TRUE);
            RefreshWlanIpDisplay();
            return 0;
        }

        case WM_TRAYICON: {
            if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP) {
                ShowWindow(hWnd, SW_SHOW);
                ShowWindow(hWnd, SW_RESTORE);
                SetForegroundWindow(hWnd);
            } else if (lParam == WM_RBUTTONUP) {
                ShowTrayContextMenu(hWnd);
            }
            return 0;
        }

        case WM_CLOSE: {
            // Minimize to system tray instead of exiting
            ShowWindow(hWnd, SW_HIDE);
            if (!g_app.first_minimize_notified) {
                g_app.first_minimize_notified = true;
                ShowTrayBalloon(L"AutoWiFi 已最小化到托盘",
                                L"程序正在后台持续监控 Wi-Fi 状态，右键托盘图标可退出。");
            }
            return 0;
        }

        case WM_DESTROY: {
            g_app.running = false;
            g_app.cv.notify_all();
            KillTimer(hWnd, 1);
            RemoveTrayIcon();
            if (g_app.hFont) DeleteObject(g_app.hFont);
            if (g_app.hBoldFont) DeleteObject(g_app.hBoldFont);
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

}  // namespace

int RunGuiApp(HINSTANCE hInstance, bool start_minimized) {
    utils::AppendLogLine(L"[启动跟踪] RunGuiApp 开始");
    g_app.hInst = hInstance;
    g_app.dpi = QuerySystemDpi();
    utils::AppendLogLine(L"[启动跟踪] 系统 DPI=" + std::to_wstring(g_app.dpi));

    INITCOMMONCONTROLSEX icex = {};
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    if (!wc.hIcon) wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kWindowClassName;
    wc.hIconSm = wc.hIcon;

    if (!RegisterClassExW(&wc)) {
        utils::AppendLogLine(L"[启动跟踪] RegisterClassExW 失败, err=" + std::to_wstring(GetLastError()));
        MessageBoxW(nullptr, L"注册窗口类失败！", L"AutoWiFi 错误", MB_ICONERROR);
        return 1;
    }
    utils::AppendLogLine(L"[启动跟踪] RegisterClassExW 成功");

    int win_w = Dp(kDesignWidth);
    int win_h = Dp(kDesignHeight);
    int screen_w = GetSystemMetrics(SM_CXSCREEN);
    int screen_h = GetSystemMetrics(SM_CYSCREEN);
    int pos_x = (screen_w - win_w) / 2;
    int pos_y = (screen_h - win_h) / 2;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    HWND hWnd = CreateWindowExW(0, kWindowClassName, kWindowTitle, style,
                                pos_x, pos_y, win_w, win_h,
                                nullptr, nullptr, hInstance, nullptr);
    if (!hWnd) {
        utils::AppendLogLine(L"[启动跟踪] CreateWindowExW 失败, err=" + std::to_wstring(GetLastError()));
        MessageBoxW(nullptr, L"创建主窗口失败！", L"AutoWiFi 错误", MB_ICONERROR);
        return 1;
    }
    utils::AppendLogLine(L"[启动跟踪] 主窗口已创建 hwnd=" + std::to_wstring(reinterpret_cast<unsigned long long>(hWnd)) +
                         L" dpi=" + std::to_wstring(QueryWindowDpi(hWnd)) +
                         L" rect=" + ([&]() { RECT r = {}; GetWindowRect(hWnd, &r); return RectToString(r); })() +
                         L" client=" + ([&]() { RECT r = {}; GetClientRect(hWnd, &r); return RectToString(r); })());

    // 把 WiFi 层诊断输出到界面日志框
    wifi::SetLogSink([](const std::wstring& msg) { PostLog(msg); });
    utils::AppendLogLine(L"[启动跟踪] 正在加载配置: " + config::GetConfigFilePath());

    // Load saved configuration
    {
        std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
        g_app.config = config::LoadConfig();
        ApplyConfigToUi(g_app.config);
    }
    utils::AppendLogLine(L"[启动跟踪] 配置加载完成");

    PostLog(L"[启动] AutoWiFi 已就绪 [Build 2026-12-25-r15 " AUTOWIFI_COMPILER_NAME
            L": WLAN IP显示+复制 + 无认证模式 + 密码不回显 + 高DPI缩放], 配置文件路径: " +
            config::GetConfigFilePath());

    // 先显示窗口，再启动后台线程（避免后台初始化期间窗口迟迟不出现）
    if (start_minimized) {
        ShowWindow(hWnd, SW_HIDE);
    } else {
        ShowWindow(hWnd, SW_SHOW);
        UpdateWindow(hWnd);
    }
    utils::AppendLogLine(L"[启动跟踪] 主窗口已显示 (start_minimized=" +
                         std::wstring(start_minimized ? L"1" : L"0") + L")");

    utils::AppendLogLine(L"[启动跟踪] 调用 StartAsyncScan");
    StartAsyncScan();
    utils::AppendLogLine(L"[启动跟踪] StartAsyncScan 返回");
    utils::AppendLogLine(L"[启动跟踪] 调用 StartAsyncTestNet");
    StartAsyncTestNet();
    utils::AppendLogLine(L"[启动跟踪] StartAsyncTestNet 返回");

    // If auto-connect is enabled and SSID is configured, trigger initial check
    // 注意: 必须在释放 cfg_mutex 之后再调用 StartAsyncConnect（其内部会再次加锁，重入会死锁）
    bool should_auto_connect = false;
    {
        std::lock_guard<std::mutex> lk(g_app.cfg_mutex);
        should_auto_connect = g_app.config.auto_connect && !g_app.config.ssid.empty();
    }
    if (should_auto_connect) {
        utils::AppendLogLine(L"[启动跟踪] 调用 StartAsyncConnect (自动连接)");
        StartAsyncConnect();
        utils::AppendLogLine(L"[启动跟踪] StartAsyncConnect 返回");
    }

    utils::AppendLogLine(L"[启动跟踪] 正在启动监控线程");
    g_app.monitor_thread = std::thread(MonitorLoop);
    utils::AppendLogLine(L"[启动跟踪] 后台线程已启动，进入消息循环");

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hWnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    utils::AppendLogLine(L"[启动跟踪] 消息循环结束");

    g_app.running = false;
    g_app.cv.notify_all();
    if (g_app.monitor_thread.joinable()) {
        g_app.monitor_thread.join();
    }

    return static_cast<int>(msg.wParam);
}

int RunConnectOnceCli() {
    AppConfig cfg = config::LoadConfig();
    if (cfg.ssid.empty()) {
        return 2;
    }
    bool ok = ExecuteConnectAndAuth(cfg, false);
    return ok ? 0 : 1;
}

#elif !defined(__APPLE__)  // Linux CLI, TUI & Daemon implementation

namespace {

std::atomic<bool> g_posix_running{true};

void PosixSignalHandler(int /*sig*/) {
    g_posix_running = false;
}

void PrintLog(const std::wstring& msg) {
    std::cout << utils::WideToUtf8(utils::CurrentTimeStr()) << " "
              << utils::WideToUtf8(msg) << std::endl;
}

const char* AuthModeName(AuthMode mode) {
    switch (mode) {
        case AuthMode::WPA2_ENT_PEAP:   return "0: 802.1X 企业认证 (PEAP-MSCHAPv2)";
        case AuthMode::PORTAL_OPEN:     return "1: 开放热点 + 网页 Captive Portal";
        case AuthMode::PORTAL_PSK:      return "2: WPA2-PSK 密码连接 + 网页 Captive Portal";
        case AuthMode::ENT_PLUS_PORTAL: return "3: 双重认证 (802.1X + 网页 Portal)";
        case AuthMode::NONE:            return "4: 无认证 (仅保持 Wi-Fi 连接)";
        default:                        return "未知";
    }
}

const char* PortalMethodName(PortalMethod method) {
    switch (method) {
        case PortalMethod::POST_FORM: return "0: POST 表单 (urlencoded)";
        case PortalMethod::POST_JSON: return "1: POST JSON";
        case PortalMethod::GET_QUERY: return "2: GET 查询参数";
        case PortalMethod::SANGFOR_RC4_POST: return "3: POST 表单 (深信服 RC4 时间戳)";
        default:                      return "未知";
    }
}

bool ExecutePosixConnectAndAuth(const AppConfig& cfg, bool is_auto_check) {
    if (cfg.ssid.empty()) {
        if (!is_auto_check) PrintLog(L"[错误] 未配置目标 Wi-Fi (SSID)，请先运行 --config 或在菜单中配置");
        return false;
    }

    WifiConnectionState wifi_st = wifi::GetConnectionState();
    bool already_on_ssid = (wifi_st.is_connected && wifi_st.current_ssid == cfg.ssid);
    bool no_auth = (cfg.auth_mode == AuthMode::NONE);

    std::wstring redirect_url;
    if (already_on_ssid) {
        if (no_auth) {
            if (!is_auto_check) {
                PrintLog(L"[正常] 当前已连接至 [" + cfg.ssid + L"]（无认证模式，仅保持 Wi-Fi 连接）");
            }
            return true;
        }
        NetStatus net = portal::CheckInternetState(redirect_url);
        if (net == NetStatus::ONLINE) {
            if (!is_auto_check) {
                PrintLog(L"[正常] 当前已连接至 [" + cfg.ssid + L"] 且外网访问正常");
            }
            return true;
        }
        if (is_auto_check) {
            PrintLog(L"[检测] 热点 [" + cfg.ssid + L"] 已关联，但外网未认证或掉线，开始自动认证...");
        }
    } else {
        PrintLog(L"[连接] 正在发起 Wi-Fi 连接: [" + cfg.ssid + L"]");
        std::wstring wifi_msg;
        bool wifi_ok = false;
        if (cfg.auth_mode == AuthMode::WPA2_ENT_PEAP || cfg.auth_mode == AuthMode::ENT_PLUS_PORTAL) {
            wifi_ok = wifi::ConnectEnterprise8021X(cfg.ssid, cfg.username, cfg.password,
                                                   cfg.domain_or_psk, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::PORTAL_OPEN) {
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, L"", true, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::PORTAL_PSK) {
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, cfg.domain_or_psk, false, wifi_msg);
        } else if (cfg.auth_mode == AuthMode::NONE) {
            bool is_open = cfg.domain_or_psk.empty();
            wifi_ok = wifi::ConnectOpenOrPsk(cfg.ssid, is_open ? L"" : cfg.domain_or_psk, is_open, wifi_msg);
        }

        PrintLog(std::wstring(wifi_ok ? L"[成功] " : L"[失败] ") + wifi_msg);
        if (!wifi_ok) return false;
    }

    if (no_auth) {
        PrintLog(L"[完成] 无认证模式：已关联 Wi-Fi，不进行认证处理");
        return true;
    }

    bool need_portal = (cfg.auth_mode == AuthMode::PORTAL_OPEN ||
                        cfg.auth_mode == AuthMode::PORTAL_PSK ||
                        cfg.auth_mode == AuthMode::ENT_PLUS_PORTAL);

    NetStatus net_after = portal::CheckInternetState(redirect_url);
    if (net_after == NetStatus::ONLINE && (!need_portal || cfg.portal_url.empty())) {
        PrintLog(L"[完成] 互联网已连通，无需额外网页认证");
        return true;
    }

    if (need_portal || net_after == NetStatus::CAPTIVE_PORTAL) {
        if (!redirect_url.empty()) {
            PrintLog(L"[探测] 检测到 Captive Portal 重定向地址: " + redirect_url);
        }
        PrintLog(L"[认证] 正在以账号 [" + cfg.username + L"] 登录网页 Portal...");
        std::wstring portal_msg;
        bool portal_ok = portal::LoginCaptivePortal(cfg, redirect_url, portal_msg);
        PrintLog(std::wstring(portal_ok ? L"[成功] " : L"[提示] ") + portal_msg);
        return portal_ok;
    }

    return true;
}

void PrintNetworkStatus() {
    WifiConnectionState st = wifi::GetConnectionState();
    if (!st.has_adapter) {
        PrintLog(L"[状态] 未检测到无线网卡接口");
        return;
    }
    if (!st.is_connected) {
        PrintLog(L"[状态] 无线网卡 [" + st.adapter_name + L"] 当前未连接任何 Wi-Fi");
        return;
    }
    std::wstring redirect_url;
    NetStatus net = portal::CheckInternetState(redirect_url);
    if (net == NetStatus::ONLINE) {
        PrintLog(L"[状态] 已连接 [" + st.current_ssid + L"] (网卡 " + st.adapter_name +
                 L", 信号 " + std::to_wstring(st.signal_quality) + L"%) | 互联网访问正常");
    } else if (net == NetStatus::CAPTIVE_PORTAL) {
        PrintLog(L"[状态] 已连接 [" + st.current_ssid + L"] | 需要网页 Portal 认证 (重定向: " +
                 (redirect_url.empty() ? L"未知" : redirect_url) + L")");
    } else {
        PrintLog(L"[状态] 已连接 [" + st.current_ssid + L"] | 无法访问外网");
    }
}

void PrintScanResults() {
    PrintLog(L"[扫描] 正在扫描周围无线网络...");
    auto list = wifi::ScanNetworks(true);
    std::cout << "------------------------------------------------------------\n";
    std::cout << "序号 | 信号  | 加密/认证类型         | SSID\n";
    std::cout << "------------------------------------------------------------\n";
    for (size_t i = 0; i < list.size(); ++i) {
        std::cout << " " << (i + 1) << "\t" << list[i].signal_quality << "%\t"
                  << utils::WideToUtf8(list[i].auth_desc) << "\t\t"
                  << utils::WideToUtf8(list[i].ssid) << "\n";
    }
    if (list.empty()) {
        std::cout << " (未扫描到无线网络或需要系统定位/Wi-Fi权限)\n";
    }
    std::cout << "------------------------------------------------------------\n";
}

std::wstring PromptLine(const std::string& prompt, const std::wstring& default_val) {
    std::string def_utf8 = utils::WideToUtf8(default_val);
    std::cout << prompt;
    if (!def_utf8.empty()) {
        std::cout << " [" << def_utf8 << "]";
    }
    std::cout << ": " << std::flush;
    std::string line;
    if (!std::getline(std::cin, line)) return default_val;
    line = utils::TrimUtf8(line);
    if (line.empty()) return default_val;
    return utils::Utf8ToWide(line);
}

void RunInteractiveConfigWizard(AppConfig& cfg) {
    std::cout << "\n=== AutoWiFi 配置向导 (" << utils::WideToUtf8(config::GetConfigFilePath()) << ") ===\n";
    cfg.ssid = PromptLine("目标 Wi-Fi 名称 (SSID)", cfg.ssid);

    std::cout << "认证模式选项:\n"
              << "  0 = 802.1X 企业认证 (PEAP-MSCHAPv2)\n"
              << "  1 = 开放热点 + 网页 Captive Portal\n"
              << "  2 = WPA2-PSK 密码连接 + 网页 Captive Portal\n"
              << "  3 = 双重认证 (802.1X + 网页 Portal)\n"
              << "  4 = 无认证 (仅保持 Wi-Fi 连接，不处理认证)\n";
    std::wstring mode_str = PromptLine("选择认证模式 (0-4)", std::to_wstring(static_cast<int>(cfg.auth_mode)));
    try {
        int m = std::stoi(utils::WideToUtf8(mode_str));
        if (m >= 0 && m <= 4) cfg.auth_mode = static_cast<AuthMode>(m);
    } catch (...) {}

    cfg.username = PromptLine("登录账号 (Username)", cfg.username);
    cfg.password = PromptLine("登录密码 (Password，直接回车保持不变)", cfg.password);

    if (cfg.auth_mode == AuthMode::PORTAL_PSK) {
        cfg.domain_or_psk = PromptLine("Wi-Fi 预共享密钥 (WPA2-PSK)", cfg.domain_or_psk);
    } else if (cfg.auth_mode == AuthMode::NONE) {
        cfg.domain_or_psk = PromptLine("Wi-Fi 密码 (开放热点留空)", cfg.domain_or_psk);
    } else if (cfg.auth_mode != AuthMode::PORTAL_OPEN) {
        cfg.domain_or_psk = PromptLine("802.1X 认证域 (选填，直接回车跳过)", cfg.domain_or_psk);
    }

    if (cfg.auth_mode != AuthMode::WPA2_ENT_PEAP && cfg.auth_mode != AuthMode::NONE) {
        cfg.portal_url = PromptLine("Portal 登录 URL (留空自动探测重定向)", cfg.portal_url);
        std::wstring pm_str = PromptLine("HTTP 提交方式 (0=POST表单, 1=POST JSON, 2=GET参数, 3=POST表单深信服RC4)",
                                         std::to_wstring(static_cast<int>(cfg.portal_method)));
        try {
            int pm = std::stoi(utils::WideToUtf8(pm_str));
            if (pm >= 0 && pm <= 3) cfg.portal_method = static_cast<PortalMethod>(pm);
        } catch (...) {}
        cfg.portal_user_field = PromptLine("Portal 账号字段名", cfg.portal_user_field);
        cfg.portal_pass_field = PromptLine("Portal 密码字段名", cfg.portal_pass_field);
        cfg.portal_extra_params = PromptLine("附加请求参数 (如 ac_id=1)", cfg.portal_extra_params);
    }

    std::wstring interval_s = PromptLine("后台断线检测间隔(秒)", std::to_wstring(cfg.check_interval_sec));
    try {
        cfg.check_interval_sec = std::clamp(std::stoi(utils::WideToUtf8(interval_s)), 3, 3600);
    } catch (...) {}

    config::SaveConfig(cfg);
    PrintLog(L"[保存] 配置已加密保存至: " + config::GetConfigFilePath());
}

int RunDaemonLoop() {
    std::signal(SIGINT, PosixSignalHandler);
    std::signal(SIGTERM, PosixSignalHandler);

    AppConfig cfg = config::LoadConfig();
    PrintLog(L"[守护] AutoWiFi 后台守护进程已启动 (按 Ctrl+C 停止)");
    PrintLog(L"[配置] 配置文件: " + config::GetConfigFilePath());

    if (!cfg.ssid.empty()) {
        ExecutePosixConnectAndAuth(cfg, false);
    }

    while (g_posix_running) {
        cfg = config::LoadConfig();
        int wait_sec = std::max(3, cfg.check_interval_sec);
        for (int i = 0; i < wait_sec * 5 && g_posix_running; ++i) {
            utils::SleepMs(200);
        }
        if (!g_posix_running) break;
        if (cfg.auto_connect && !cfg.ssid.empty()) {
            ExecutePosixConnectAndAuth(cfg, true);
        }
    }

    PrintLog(L"[退出] AutoWiFi 守护进程已停止");
    return 0;
}

void PrintUsage(const char* prog) {
    std::cout << "AutoWiFi - 跨平台自动认证 Wi-Fi 客户端 (Windows / macOS / Linux)\n\n"
              << "用法:\n"
              << "  " << prog << "                  启动交互式终端控制菜单\n"
              << "  " << prog << " --daemon (-d/-m) 启动后台断线自动重连守护进程\n"
              << "  " << prog << " --connect-once (-c) 立即执行一次连接与认证后退出\n"
              << "  " << prog << " --status (-s)    检测当前无线连接与互联网/Portal状态\n"
              << "  " << prog << " --scan           扫描并列出周围 Wi-Fi 网络\n"
              << "  " << prog << " --config         运行交互式账号密码与 Portal 配置向导\n"
              << "  " << prog << " --disconnect     断开当前 Wi-Fi 连接\n"
              << "  " << prog << " --help (-h)      显示此帮助信息\n";
}

}  // namespace

int RunConnectOnceCli() {
    wifi::SetLogSink([](const std::wstring& msg) { PrintLog(msg); });
    AppConfig cfg = config::LoadConfig();
    if (cfg.ssid.empty()) {
        PrintLog(L"[错误] 尚未配置 SSID，请先执行 --config");
        return 2;
    }
    bool ok = ExecutePosixConnectAndAuth(cfg, false);
    return ok ? 0 : 1;
}

int RunPosixApp(int argc, char* argv[]) {
    wifi::SetLogSink([](const std::wstring& msg) { PrintLog(msg); });
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            PrintUsage(argv[0]);
            return 0;
        }
        if (arg == "--connect-once" || arg == "-c") {
            return RunConnectOnceCli();
        }
        if (arg == "--daemon" || arg == "--minimized" || arg == "--tray" || arg == "-d" || arg == "-m") {
            return RunDaemonLoop();
        }
        if (arg == "--status" || arg == "-s") {
            PrintNetworkStatus();
            return 0;
        }
        if (arg == "--scan") {
            PrintScanResults();
            return 0;
        }
        if (arg == "--disconnect") {
            std::wstring msg;
            bool ok = wifi::Disconnect(msg);
            PrintLog(msg);
            return ok ? 0 : 1;
        }
        if (arg == "--config") {
            AppConfig cfg = config::LoadConfig();
            RunInteractiveConfigWizard(cfg);
            return 0;
        }
    }

    // Interactive Terminal Menu Mode when invoked without arguments
    while (true) {
        AppConfig cfg = config::LoadConfig();
        std::cout << "\n============================================================\n"
                  << "  AutoWiFi - 自动认证 Wi-Fi 客户端 (802.1X & Captive Portal)\n"
                  << "============================================================\n"
                  << "  当前配置 SSID : " << (cfg.ssid.empty() ? "(未设置)" : utils::WideToUtf8(cfg.ssid)) << "\n"
                  << "  认证方式      : " << AuthModeName(cfg.auth_mode) << "\n"
                  << "  登录账号      : " << (cfg.username.empty() ? "(未设置)" : utils::WideToUtf8(cfg.username)) << "\n"
                  << "  Portal 方式   : " << PortalMethodName(cfg.portal_method) << "\n"
                  << "  开机自启状态  : " << (cfg.auto_start ? "已启用" : "未启用")
                  << " | 检测间隔: " << cfg.check_interval_sec << " 秒\n"
                  << "------------------------------------------------------------\n"
                  << "  [1] 立即连接并认证 (Connect & Auth Now)\n"
                  << "  [2] 检测当前网络与 Portal 状态 (Check Status)\n"
                  << "  [3] 扫描周围 Wi-Fi 热点 (Scan Networks)\n"
                  << "  [4] 配置 Wi-Fi 账号密码与 Portal 参数 (Configure)\n"
                  << "  [5] 启动后台自动重连监控循环 (Start Monitor Daemon)\n"
                  << "  [6] 切换开机自动启动 (Toggle Auto-Start)\n"
                  << "  [7] 断开当前 Wi-Fi 连接 (Disconnect)\n"
                  << "  [0] 退出程序 (Exit)\n"
                  << "============================================================\n"
                  << "请选择操作 [0-7]: " << std::flush;

        std::string choice;
        if (!std::getline(std::cin, choice)) break;
        choice = utils::TrimUtf8(choice);

        if (choice == "0" || choice == "q" || choice == "exit") {
            break;
        } else if (choice == "1") {
            ExecutePosixConnectAndAuth(cfg, false);
        } else if (choice == "2") {
            PrintNetworkStatus();
        } else if (choice == "3") {
            PrintScanResults();
        } else if (choice == "4") {
            RunInteractiveConfigWizard(cfg);
        } else if (choice == "5") {
            g_posix_running = true;
            RunDaemonLoop();
        } else if (choice == "6") {
            cfg.auto_start = !cfg.auto_start;
            config::SaveConfig(cfg);
            PrintLog(cfg.auto_start ? L"[设置] 已开启开机自启" : L"[设置] 已关闭开机自启");
        } else if (choice == "7") {
            std::wstring msg;
            wifi::Disconnect(msg);
            PrintLog(msg);
        }
    }
    return 0;
}

#endif
