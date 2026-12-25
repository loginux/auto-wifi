#include "gui.h"
#include "utils.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <string>

namespace {

LONG WINAPI AutoWiFiUnhandledExceptionFilter(EXCEPTION_POINTERS* info) {
    DWORD code = (info && info->ExceptionRecord) ? info->ExceptionRecord->ExceptionCode : 0;
    unsigned long long addr = (info && info->ExceptionRecord)
                                  ? reinterpret_cast<unsigned long long>(info->ExceptionRecord->ExceptionAddress)
                                  : 0ULL;
    wchar_t buf[512];
    swprintf(buf, 512, L"[崩溃] 未处理异常 code=0x%08lX address=0x%llX",
             static_cast<unsigned long>(code), addr);
    utils::AppendLogLine(buf);
    return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE /*hPrevInstance*/, PWSTR /*pCmdLine*/, int /*nCmdShow*/) {
    SetUnhandledExceptionFilter(AutoWiFiUnhandledExceptionFilter);
    utils::AppendLogLine(L"[启动跟踪] wWinMain 进入, 命令行=" + std::wstring(GetCommandLineW()));

    bool start_minimized = false;
    bool connect_once = false;

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring arg = argv[i];
            if (arg == L"--minimized" || arg == L"--tray" || arg == L"--daemon" || arg == L"-m" || arg == L"-d") {
                start_minimized = true;
            } else if (arg == L"--connect-once" || arg == L"-c") {
                connect_once = true;
            }
        }
        LocalFree(argv);
    }

    if (connect_once) {
        int ret = RunConnectOnceCli();
        utils::AppendLogLine(L"[启动跟踪] RunConnectOnceCli 返回 " + std::to_wstring(ret));
        return ret;
    }

    // Ensure single instance for GUI/Tray mode
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\AutoWiFi_SingleInstance_Mutex");
    DWORD mutex_err = GetLastError();
    if (hMutex && mutex_err == ERROR_ALREADY_EXISTS) {
        utils::AppendLogLine(L"[启动跟踪] 单实例互斥体已存在，查找已有窗口");
        HWND hExisting = FindWindowW(L"AutoWiFiMainWindowClass", nullptr);
        if (!hExisting) {
            Sleep(400);
            hExisting = FindWindowW(L"AutoWiFiMainWindowClass", nullptr);
        }
        if (hExisting) {
            utils::AppendLogLine(L"[启动跟踪] 已找到旧实例窗口，激活后退出本次启动");
            ShowWindow(hExisting, SW_SHOW);
            ShowWindow(hExisting, SW_RESTORE);
            SetForegroundWindow(hExisting);
            CloseHandle(hMutex);
            return 0;
        }
        utils::AppendLogLine(L"[启动跟踪] 未找到已有窗口（残留互斥体），继续创建新窗口");
    }

    int ret = RunGuiApp(hInstance, start_minimized);
    utils::AppendLogLine(L"[启动跟踪] RunGuiApp 返回 " + std::to_wstring(ret));

    if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
    }
    return ret;
}

#else

int main(int argc, char* argv[]) {
    return RunPosixApp(argc, argv);
}

#endif
