#include "wifi_manager.h"
#include "utils.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wlanapi.h>
#include <iphlpapi.h>
#else
#include <unistd.h>
#include <fstream>
#endif

#include <algorithm>
#include <map>
#include <mutex>
#include <sstream>

namespace wifi {

namespace {

std::mutex g_log_mutex;
LogSink g_log_sink;

}  // namespace

void SetLogSink(LogSink sink) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    g_log_sink = std::move(sink);
}

namespace {

void DiagLog(const std::wstring& message) {
    LogSink sink;
    {
        std::lock_guard<std::mutex> lk(g_log_mutex);
        sink = g_log_sink;
    }
    if (sink) {
        sink(L"[WiFi诊断] " + message);
    }
}

}  // namespace

#ifdef _WIN32

namespace {

struct ScopedWlanHandle {
    HANDLE handle = nullptr;
    DWORD open_status = ERROR_SUCCESS;
    DWORD negotiated_version = 0;
    ScopedWlanHandle() {
        open_status = WlanOpenHandle(2, nullptr, &negotiated_version, &handle);
        if (open_status != ERROR_SUCCESS) {
            handle = nullptr;
        }
    }
    ~ScopedWlanHandle() {
        if (handle) WlanCloseHandle(handle, nullptr);
    }
    bool valid() const { return handle != nullptr; }
};

std::wstring FormatWinError(DWORD code) {
    if (code == ERROR_SUCCESS) {
        return L"0 (ERROR_SUCCESS)";
    }
    wchar_t* msg = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring text;
    if (n > 0 && msg) {
        text.assign(msg, n);
        LocalFree(msg);
        while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) {
            text.pop_back();
        }
    }
    std::wostringstream ss;
    ss << code << L" (0x" << std::hex << std::uppercase << code << L")";
    if (!text.empty()) ss << L" " << text;
    return ss.str();
}

std::wstring RegReadString(HKEY root, const std::wstring& subkey, const wchar_t* value_name) {
    DWORD type = 0;
    DWORD size = 0;
    if (RegGetValueW(root, subkey.c_str(), value_name, RRF_RT_REG_SZ, &type, nullptr, &size) != ERROR_SUCCESS ||
        size == 0) {
        return L"<未设置>";
    }
    std::wstring data(size / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, subkey.c_str(), value_name, RRF_RT_REG_SZ, &type, &data[0], &size) != ERROR_SUCCESS) {
        return L"<读取失败>";
    }
    while (!data.empty() && data.back() == L'\0') data.pop_back();
    return data.empty() ? L"<空>" : data;
}

std::wstring RegReadDword(HKEY root, const std::wstring& subkey, const wchar_t* value_name) {
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    if (RegGetValueW(root, subkey.c_str(), value_name, RRF_RT_REG_DWORD, &type, &data, &size) != ERROR_SUCCESS) {
        return L"?";
    }
    return std::to_wstring(data);
}

int ParseDecimalInt(const std::wstring& s) {
    int v = 0;
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') break;
        v = v * 10 + static_cast<int>(c - L'0');
    }
    return v;
}

void LogEnvironmentInfo() {
    const std::wstring kCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    std::wstring product = RegReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductName");
    std::wstring display = RegReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DisplayVersion");
    std::wstring build = RegReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"CurrentBuildNumber");
    std::wstring ubr = RegReadDword(HKEY_LOCAL_MACHINE, kCurrentVersion, L"UBR");
    DiagLog(L"系统=" + product + L" 版本=" + display + L" 构建=" + build + L"." + ubr);

    const std::wstring kLoc =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";
    std::wstring hklm_loc = RegReadString(HKEY_LOCAL_MACHINE, kLoc, L"Value");
    std::wstring hklm_np = RegReadString(HKEY_LOCAL_MACHINE, kLoc + L"\\NonPackaged", L"Value");
    std::wstring hkcu_loc = RegReadString(HKEY_CURRENT_USER, kLoc, L"Value");
    std::wstring hkcu_np = RegReadString(HKEY_CURRENT_USER, kLoc + L"\\NonPackaged", L"Value");
    DiagLog(L"定位许可: HKLM.location=" + hklm_loc + L", HKLM.NonPackaged=" + hklm_np +
            L", HKCU.location=" + hkcu_loc + L", HKCU.NonPackaged=" + hkcu_np);
    if (ParseDecimalInt(build) >= 26100 &&
        (hklm_loc != L"Allow" || hkcu_loc != L"Allow" || hkcu_np != L"Allow")) {
        DiagLog(L"警告: Win11 24H2+ 的 Wi-Fi 扫描/读取当前连接需要定位权限（否则 wlanapi 返回 ERROR_ACCESS_DENIED）。"
                L"请到 设置 -> 隐私和安全性 -> 定位 开启：定位服务、让应用访问你的位置、让桌面应用访问你的位置");
    }
}

std::wstring GuidToString(const GUID& g) {
    wchar_t buf[64] = {0};
    swprintf(buf, 64, L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.Data1, g.Data2, g.Data3,
             g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return buf;
}

const wchar_t* InterfaceStateName(WLAN_INTERFACE_STATE state) {
    switch (state) {
        case wlan_interface_state_not_ready: return L"未就绪";
        case wlan_interface_state_connected: return L"已连接";
        case wlan_interface_state_ad_hoc_network_formed: return L"AdHoc";
        case wlan_interface_state_disconnecting: return L"断开中";
        case wlan_interface_state_disconnected: return L"已断开";
        case wlan_interface_state_associating: return L"关联中";
        case wlan_interface_state_discovering: return L"发现中";
        case wlan_interface_state_authenticating: return L"认证中";
        default: return L"未知状态";
    }
}

std::wstring AuthAlgName(DWORD alg) {
    switch (alg) {
        case DOT11_AUTH_ALGO_80211_OPEN: return L"开放(OPEN)";
        case DOT11_AUTH_ALGO_80211_SHARED_KEY: return L"共享密钥(SHARED_KEY)";
        case DOT11_AUTH_ALGO_WPA: return L"WPA-企业";
        case DOT11_AUTH_ALGO_WPA_PSK: return L"WPA-个人";
        case DOT11_AUTH_ALGO_WPA_NONE: return L"WPA-NONE";
        case DOT11_AUTH_ALGO_RSNA: return L"WPA2-企业(RSNA)";
        case DOT11_AUTH_ALGO_RSNA_PSK: return L"WPA2-个人(RSNA_PSK)";
        default: return L"算法#" + std::to_wstring(alg);
    }
}

void LogRadioState(HANDLE wlan, const GUID& if_guid) {
    WLAN_RADIO_STATE* radio = nullptr;
    DWORD size = 0;
    WLAN_OPCODE_VALUE_TYPE opcode_type;
    DWORD err = WlanQueryInterface(wlan, &if_guid, wlan_intf_opcode_radio_state, nullptr, &size,
                                   reinterpret_cast<PVOID*>(&radio), &opcode_type);
    if (err != ERROR_SUCCESS || !radio) {
        DiagLog(L"  读取无线电状态失败: " + FormatWinError(err));
        return;
    }
    for (DWORD i = 0; i < radio->dwNumberOfPhys && i < WLAN_MAX_PHY_INDEX; ++i) {
        const WLAN_PHY_RADIO_STATE& phy = radio->PhyRadioState[i];
        DiagLog(L"  PHY[" + std::to_wstring(phy.dwPhyIndex) + L"] 软件射频=" +
                (phy.dot11SoftwareRadioState == dot11_radio_state_on ? L"开" : L"关") +
                L" 硬件射频=" +
                (phy.dot11HardwareRadioState == dot11_radio_state_on ? L"开" : L"关"));
    }
    WlanFreeMemory(radio);
}

std::wstring SsidToWide(const DOT11_SSID& ssid) {
    if (ssid.uSSIDLength == 0 || ssid.uSSIDLength > DOT11_SSID_MAX_LENGTH) {
        return L"";
    }
    std::string raw(reinterpret_cast<const char*>(ssid.ucSSID), ssid.uSSIDLength);
    std::wstring w = utils::Utf8ToWide(raw);
    if (!w.empty()) return w;
    // Fallback to ANSI codepage if SSID is GBK encoded
    int len = MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring res(len, 0);
    MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), &res[0], len);
    return res;
}

DOT11_SSID WideToDot11Ssid(const std::wstring& ssid) {
    DOT11_SSID res = {0, {0}};
    std::string utf8 = utils::WideToUtf8(ssid);
    ULONG len = static_cast<ULONG>(std::min<size_t>(utf8.size(), DOT11_SSID_MAX_LENGTH));
    res.uSSIDLength = len;
    for (ULONG i = 0; i < len; ++i) {
        res.ucSSID[i] = static_cast<UCHAR>(utf8[i]);
    }
    return res;
}

std::wstring FormatReasonCode(DWORD reason) {
    wchar_t buf[512] = {0};
    if (WlanReasonCodeToString(reason, 512, buf, nullptr) == ERROR_SUCCESS && buf[0] != L'\0') {
        return buf;
    }
    return L"ReasonCode=" + std::to_wstring(reason);
}

std::wstring BuildEnterpriseProfileXml(const std::wstring& ssid) {
    std::wstring escaped_ssid = utils::EscapeXml(ssid);
    std::wstring hex_ssid = utils::StringToHex(utils::WideToUtf8(ssid));

    std::wstringstream ss;
    ss << L"<?xml version=\"1.0\"?>\r\n"
       << L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n"
       << L"  <name>" << escaped_ssid << L"</name>\r\n"
       << L"  <SSIDConfig>\r\n"
       << L"    <SSID>\r\n"
       << L"      <hex>" << hex_ssid << L"</hex>\r\n"
       << L"      <name>" << escaped_ssid << L"</name>\r\n"
       << L"    </SSID>\r\n"
       << L"  </SSIDConfig>\r\n"
       << L"  <connectionType>ESS</connectionType>\r\n"
       << L"  <connectionMode>auto</connectionMode>\r\n"
       << L"  <autoSwitch>false</autoSwitch>\r\n"
       << L"  <MSM>\r\n"
       << L"    <security>\r\n"
       << L"      <authEncryption>\r\n"
       << L"        <authentication>WPA2</authentication>\r\n"
       << L"        <encryption>AES</encryption>\r\n"
       << L"        <useOneX>true</useOneX>\r\n"
       << L"      </authEncryption>\r\n"
       << L"      <PMKCacheMode>enabled</PMKCacheMode>\r\n"
       << L"      <PMKCacheTTL>720</PMKCacheTTL>\r\n"
       << L"      <PMKCacheSize>128</PMKCacheSize>\r\n"
       << L"      <preAuthMode>disabled</preAuthMode>\r\n"
       << L"      <OneX xmlns=\"http://www.microsoft.com/networking/OneX/v1\">\r\n"
       << L"        <cacheUserData>true</cacheUserData>\r\n"
       << L"        <authMode>user</authMode>\r\n"
       << L"        <EAPConfig>\r\n"
       << L"          <EapHostConfig xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\r\n"
       << L"            <EapMethod>\r\n"
       << L"              <Type xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">25</Type>\r\n"
       << L"              <VendorId xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">0</VendorId>\r\n"
       << L"              <VendorType xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">0</VendorType>\r\n"
       << L"              <AuthorId xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">0</AuthorId>\r\n"
       << L"            </EapMethod>\r\n"
       << L"            <Config xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\r\n"
       << L"              <Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\">\r\n"
       << L"                <Type>25</Type>\r\n"
       << L"                <EapType xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1\">\r\n"
       << L"                  <ServerValidation>\r\n"
       << L"                    <DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>\r\n"
       << L"                    <ServerNames></ServerNames>\r\n"
       << L"                  </ServerValidation>\r\n"
       << L"                  <FastReconnect>true</FastReconnect>\r\n"
       << L"                  <InnerEapOptional>false</InnerEapOptional>\r\n"
       << L"                  <Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\">\r\n"
       << L"                    <Type>26</Type>\r\n"
       << L"                    <EapType xmlns=\"http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1\">\r\n"
       << L"                      <UseWinLogonCredentials>false</UseWinLogonCredentials>\r\n"
       << L"                    </EapType>\r\n"
       << L"                  </Eap>\r\n"
       << L"                  <EnableQuarantineChecks>false</EnableQuarantineChecks>\r\n"
       << L"                  <RequireCryptoBinding>false</RequireCryptoBinding>\r\n"
       << L"                  <PeapExtensions>\r\n"
       << L"                    <PerformServerValidation xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2\">false</PerformServerValidation>\r\n"
       << L"                    <AcceptServerName xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2\">false</AcceptServerName>\r\n"
       << L"                  </PeapExtensions>\r\n"
       << L"                </EapType>\r\n"
       << L"              </Eap>\r\n"
       << L"            </Config>\r\n"
       << L"          </EapHostConfig>\r\n"
       << L"        </EAPConfig>\r\n"
       << L"      </OneX>\r\n"
       << L"    </security>\r\n"
       << L"  </MSM>\r\n"
       << L"</WLANProfile>";
    return ss.str();
}

std::wstring BuildPeapUserCredentialsXml(const std::wstring& username,
                                         const std::wstring& password,
                                         const std::wstring& domain) {
    std::wstring esc_user = utils::EscapeXml(username);
    std::wstring esc_pass = utils::EscapeXml(password);
    std::wstring esc_domain = utils::EscapeXml(domain);

    std::wstringstream ss;
    ss << L"<?xml version=\"1.0\"?>\r\n"
       << L"<EapHostUserCredentials xmlns=\"http://www.microsoft.com/provisioning/EapHostUserCredentials\" "
       << L"xmlns:eapCommon=\"http://www.microsoft.com/provisioning/EapCommon\" "
       << L"xmlns:baseEap=\"http://www.microsoft.com/provisioning/BaseEapMethodUserPropertiesV1\">\r\n"
       << L"  <EapMethod>\r\n"
       << L"    <eapCommon:Type>25</eapCommon:Type>\r\n"
       << L"    <eapCommon:AuthorId>0</eapCommon:AuthorId>\r\n"
       << L"  </EapMethod>\r\n"
       << L"  <Credentials xmlns:eapUser=\"http://www.microsoft.com/provisioning/EapUserPropertiesV1\" "
       << L"xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
       << L"xmlns:baseEap=\"http://www.microsoft.com/provisioning/BaseEapUserPropertiesV1\" "
       << L"xmlns:MsPeap=\"http://www.microsoft.com/provisioning/MsPeapUserPropertiesV1\" "
       << L"xmlns:MsChapV2=\"http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1\">\r\n"
       << L"    <baseEap:Eap>\r\n"
       << L"      <baseEap:Type>25</baseEap:Type>\r\n"
       << L"      <MsPeap:EapType>\r\n"
       << L"        <MsPeap:RoutingIdentity>" << esc_user << L"</MsPeap:RoutingIdentity>\r\n"
       << L"        <baseEap:Eap>\r\n"
       << L"          <baseEap:Type>26</baseEap:Type>\r\n"
       << L"          <MsChapV2:EapType>\r\n"
       << L"            <MsChapV2:Username>" << esc_user << L"</MsChapV2:Username>\r\n"
       << L"            <MsChapV2:Password>" << esc_pass << L"</MsChapV2:Password>\r\n"
       << L"            <MsChapV2:LogonDomain>" << esc_domain << L"</MsChapV2:LogonDomain>\r\n"
       << L"          </MsChapV2:EapType>\r\n"
       << L"        </baseEap:Eap>\r\n"
       << L"      </MsPeap:EapType>\r\n"
       << L"    </baseEap:Eap>\r\n"
       << L"  </Credentials>\r\n"
       << L"</EapHostUserCredentials>";
    return ss.str();
}

std::wstring BuildOpenOrPskProfileXml(const std::wstring& ssid, const std::wstring& psk, bool is_open) {
    std::wstring escaped_ssid = utils::EscapeXml(ssid);
    std::wstring hex_ssid = utils::StringToHex(utils::WideToUtf8(ssid));
    std::wstring escaped_psk = utils::EscapeXml(psk);

    std::wstringstream ss;
    ss << L"<?xml version=\"1.0\"?>\r\n"
       << L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n"
       << L"  <name>" << escaped_ssid << L"</name>\r\n"
       << L"  <SSIDConfig>\r\n"
       << L"    <SSID>\r\n"
       << L"      <hex>" << hex_ssid << L"</hex>\r\n"
       << L"      <name>" << escaped_ssid << L"</name>\r\n"
       << L"    </SSID>\r\n"
       << L"  </SSIDConfig>\r\n"
       << L"  <connectionType>ESS</connectionType>\r\n"
       << L"  <connectionMode>auto</connectionMode>\r\n"
       << L"  <MSM>\r\n"
       << L"    <security>\r\n"
       << L"      <authEncryption>\r\n";
    if (is_open) {
        ss << L"        <authentication>open</authentication>\r\n"
           << L"        <encryption>none</encryption>\r\n"
           << L"        <useOneX>false</useOneX>\r\n"
           << L"      </authEncryption>\r\n";
    } else {
        ss << L"        <authentication>WPA2PSK</authentication>\r\n"
           << L"        <encryption>AES</encryption>\r\n"
           << L"        <useOneX>false</useOneX>\r\n"
           << L"      </authEncryption>\r\n"
           << L"      <sharedKey>\r\n"
           << L"        <keyType>passPhrase</keyType>\r\n"
           << L"        <protected>false</protected>\r\n"
           << L"        <keyMaterial>" << escaped_psk << L"</keyMaterial>\r\n"
           << L"      </sharedKey>\r\n";
    }
    ss << L"    </security>\r\n"
       << L"  </MSM>\r\n"
       << L"</WLANProfile>";
    return ss.str();
}

bool WaitUntilConnected(const std::wstring& target_ssid, int timeout_ms) {
    int elapsed = 0;
    const int step = 400;
    while (elapsed < timeout_ms) {
        utils::SleepMs(step);
        elapsed += step;
        WifiConnectionState st = GetConnectionState();
        if (st.is_connected && st.current_ssid == target_ssid) {
            return true;
        }
    }
    return false;
}

}  // namespace

WifiConnectionState GetConnectionState() {
    WifiConnectionState state;
    ScopedWlanHandle wlan;
    if (!wlan.valid()) return state;

    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    if (WlanEnumInterfaces(wlan.handle, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList) {
        return state;
    }

    if (pIfList->dwNumberOfItems > 0) {
        state.has_adapter = true;
        const WLAN_INTERFACE_INFO& ifInfo = pIfList->InterfaceInfo[0];
        state.adapter_name = ifInfo.strInterfaceDescription;

        if (ifInfo.isState == wlan_interface_state_connected) {
            PWLAN_CONNECTION_ATTRIBUTES pConnAttr = nullptr;
            DWORD dataSize = 0;
            WLAN_OPCODE_VALUE_TYPE opcodeType;
            if (WlanQueryInterface(wlan.handle, &ifInfo.InterfaceGuid,
                                   wlan_intf_opcode_current_connection, nullptr,
                                   &dataSize, reinterpret_cast<PVOID*>(&pConnAttr),
                                   &opcodeType) == ERROR_SUCCESS && pConnAttr) {
                if (pConnAttr->isState == wlan_interface_state_connected) {
                    state.is_connected = true;
                    state.current_ssid = SsidToWide(pConnAttr->wlanAssociationAttributes.dot11Ssid);
                    state.signal_quality = static_cast<int>(pConnAttr->wlanAssociationAttributes.wlanSignalQuality);
                }
                WlanFreeMemory(pConnAttr);
            }
        }
    }

    WlanFreeMemory(pIfList);
    return state;
}

std::wstring GetWlanIpAddress() {
    WifiConnectionState st = GetConnectionState();
    std::wstring target_name = st.adapter_name;

    ULONG size = 16 * 1024;
    std::vector<unsigned char> buf;
    ULONG ret = ERROR_BUFFER_OVERFLOW;
    PIP_ADAPTER_ADDRESSES addrs = nullptr;
    for (int attempt = 0; attempt < 3 && ret == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buf.resize(size);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        ret = GetAdaptersAddresses(AF_INET,
                                   GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                   nullptr, addrs, &size);
        if (ret == ERROR_BUFFER_OVERFLOW) {
            size *= 2;
        }
    }
    if (ret != NO_ERROR || !addrs) {
        return L"";
    }

    std::wstring matched_ip;
    std::wstring any_wifi_ip;
    for (PIP_ADAPTER_ADDRESSES a = addrs; a != nullptr; a = a->Next) {
        if (a->IfType != IF_TYPE_IEEE80211) continue;
        if (a->OperStatus != IfOperStatusUp) continue;

        std::wstring ip;
        for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            const sockaddr_in* sin = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
            const unsigned char* b = reinterpret_cast<const unsigned char*>(&sin->sin_addr);
            wchar_t tmp[32];
            swprintf(tmp, 32, L"%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
            if (!ip.empty()) ip += L", ";
            ip += tmp;
        }
        if (ip.empty()) continue;

        if (!target_name.empty() && (target_name == a->Description || target_name == a->FriendlyName)) {
            matched_ip = ip;
            break;
        }
        if (any_wifi_ip.empty()) {
            any_wifi_ip = ip;
        }
    }
    return !matched_ip.empty() ? matched_ip : any_wifi_ip;
}

std::vector<WifiNetworkInfo> ScanNetworks(bool trigger_active_scan) {
    std::vector<WifiNetworkInfo> results;
    DiagLog(L"=== 开始 Wi-Fi 扫描 (主动=" + std::wstring(trigger_active_scan ? L"是" : L"否") + L") ===");
    LogEnvironmentInfo();

    ScopedWlanHandle wlan;
    if (!wlan.valid()) {
        DiagLog(L"WlanOpenHandle 失败: " + FormatWinError(wlan.open_status));
        return results;
    }
    DiagLog(L"WlanOpenHandle 成功, 协商版本=" + std::to_wstring(wlan.negotiated_version));

    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    DWORD enum_err = WlanEnumInterfaces(wlan.handle, nullptr, &pIfList);
    if (enum_err != ERROR_SUCCESS || !pIfList) {
        DiagLog(L"WlanEnumInterfaces 失败: " + FormatWinError(enum_err));
        if (pIfList) WlanFreeMemory(pIfList);
        return results;
    }

    DiagLog(L"WlanEnumInterfaces 成功, 接口数=" + std::to_wstring(pIfList->dwNumberOfItems));
    for (DWORD i = 0; i < pIfList->dwNumberOfItems; ++i) {
        const WLAN_INTERFACE_INFO& info = pIfList->InterfaceInfo[i];
        std::wostringstream oss;
        oss << L"  接口[" << i << L"] 描述=" << info.strInterfaceDescription
            << L" GUID=" << GuidToString(info.InterfaceGuid)
            << L" 状态=" << InterfaceStateName(info.isState) << L"(" << static_cast<int>(info.isState) << L")";
        DiagLog(oss.str());
    }

    if (pIfList->dwNumberOfItems == 0) {
        DiagLog(L"未枚举到任何无线网卡接口");
        WlanFreeMemory(pIfList);
        return results;
    }

    GUID ifGuid = pIfList->InterfaceInfo[0].InterfaceGuid;
    LogRadioState(wlan.handle, ifGuid);
    WlanFreeMemory(pIfList);

    if (trigger_active_scan) {
        DiagLog(L"正在调用 WlanScan ...");
        DWORD scan_err = WlanScan(wlan.handle, &ifGuid, nullptr, nullptr, nullptr);
        std::wstring scan_msg = L"WlanScan 返回: " + FormatWinError(scan_err);
        if (scan_err == ERROR_ACCESS_DENIED) {
            scan_msg += L" [权限不足: 请开启定位服务及“让桌面应用访问你的位置”(Win11 24H2+)]";
        }
        DiagLog(scan_msg);
        utils::SleepMs(650);
        DiagLog(L"WlanScan 已等待 650ms");
    }

    PWLAN_AVAILABLE_NETWORK_LIST pNetList = nullptr;
    DWORD list_err = WlanGetAvailableNetworkList(wlan.handle, &ifGuid, 0, nullptr, &pNetList);
    if (list_err != ERROR_SUCCESS || !pNetList) {
        std::wstring msg = L"WlanGetAvailableNetworkList 失败: " + FormatWinError(list_err);
        if (list_err == ERROR_ACCESS_DENIED) {
            msg += L" [权限不足: 请开启定位服务及“让桌面应用访问你的位置”(Win11 24H2+)]";
        }
        DiagLog(msg);
        if (pNetList) WlanFreeMemory(pNetList);
    } else {
        DiagLog(L"WlanGetAvailableNetworkList 成功, 原始条目数=" + std::to_wstring(pNetList->dwNumberOfItems));
        std::map<std::wstring, WifiNetworkInfo> best_by_ssid;
        DWORD empty_ssid_count = 0;
        for (DWORD i = 0; i < pNetList->dwNumberOfItems; ++i) {
            const WLAN_AVAILABLE_NETWORK& net = pNetList->Network[i];
            std::wstring ssid = SsidToWide(net.dot11Ssid);
            std::string raw_ssid(reinterpret_cast<const char*>(net.dot11Ssid.ucSSID),
                                 net.dot11Ssid.uSSIDLength);
            DiagLog(L"  网络[" + std::to_wstring(i) + L"] SSID=\"" + ssid + L"\" 原始HEX=" +
                    utils::StringToHex(raw_ssid) + L" 信号=" + std::to_wstring(net.wlanSignalQuality) +
                    L"% 加密=" + (net.bSecurityEnabled ? L"是" : L"否") +
                    L" 认证=" + AuthAlgName(net.dot11DefaultAuthAlgorithm) +
                    L" flags=" + std::to_wstring(net.dwFlags));
            if (ssid.empty()) {
                ++empty_ssid_count;
                continue;
            }

            WifiNetworkInfo info;
            info.ssid = ssid;
            info.signal_quality = static_cast<int>(net.wlanSignalQuality);
            info.is_secure = (net.bSecurityEnabled != FALSE);

            switch (net.dot11DefaultAuthAlgorithm) {
                case DOT11_AUTH_ALGO_80211_OPEN:
                    info.auth_desc = L"开放网络 (Portal)";
                    info.is_8021x = false;
                    break;
                case DOT11_AUTH_ALGO_WPA:
                case DOT11_AUTH_ALGO_RSNA:
                    info.auth_desc = L"802.1X 企业认证";
                    info.is_8021x = true;
                    break;
                case DOT11_AUTH_ALGO_WPA_PSK:
                case DOT11_AUTH_ALGO_RSNA_PSK:
                    info.auth_desc = L"WPA2-个人";
                    info.is_8021x = false;
                    break;
                default:
                    if (net.dot11DefaultAuthAlgorithm >= 8) {
                        info.auth_desc = L"WPA3/高级加密";
                    } else {
                        info.auth_desc = L"其他加密";
                    }
                    break;
            }

            auto it = best_by_ssid.find(ssid);
            if (it == best_by_ssid.end() || info.signal_quality > it->second.signal_quality) {
                best_by_ssid[ssid] = info;
            }
        }
        for (auto& kv : best_by_ssid) {
            results.push_back(kv.second);
        }
        std::sort(results.begin(), results.end(), [](const WifiNetworkInfo& a, const WifiNetworkInfo& b) {
            return a.signal_quality > b.signal_quality;
        });
        DiagLog(L"跳过空 SSID 条目数=" + std::to_wstring(empty_ssid_count) +
                L", 去重后有效网络数=" + std::to_wstring(results.size()));
        WlanFreeMemory(pNetList);
    }

    // 额外读取 BSS 列表用于诊断：不受“可用网络”过滤逻辑影响
    PWLAN_BSS_LIST pBssList = nullptr;
    DWORD bss_err = WlanGetNetworkBssList(wlan.handle, &ifGuid, nullptr, dot11_BSS_type_any, FALSE, nullptr,
                                          &pBssList);
    if (bss_err != ERROR_SUCCESS || !pBssList) {
        std::wstring msg = L"WlanGetNetworkBssList 失败: " + FormatWinError(bss_err);
        if (bss_err == ERROR_ACCESS_DENIED) {
            msg += L" [权限不足: 请开启定位服务及“让桌面应用访问你的位置”(Win11 24H2+)]";
        }
        DiagLog(msg);
        if (pBssList) WlanFreeMemory(pBssList);
    } else {
        DiagLog(L"WlanGetNetworkBssList 成功, BSS 条目数=" + std::to_wstring(pBssList->dwNumberOfItems));
        WlanFreeMemory(pBssList);
    }

    DiagLog(L"=== 扫描结束, 返回网络数=" + std::to_wstring(results.size()) + L" ===");
    return results;
}

bool ConnectEnterprise8021X(const std::wstring& ssid,
                            const std::wstring& username,
                            const std::wstring& password,
                            const std::wstring& domain,
                            std::wstring& out_message) {
    if (ssid.empty()) {
        out_message = L"SSID 不能为空";
        return false;
    }
    if (username.empty()) {
        out_message = L"802.1X 认证账号不能为空";
        return false;
    }

    ScopedWlanHandle wlan;
    if (!wlan.valid()) {
        out_message = L"无法打开 Windows WLAN 服务句柄";
        return false;
    }

    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    if (WlanEnumInterfaces(wlan.handle, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList || pIfList->dwNumberOfItems == 0) {
        if (pIfList) WlanFreeMemory(pIfList);
        out_message = L"未检测到可用的无线网卡接口";
        return false;
    }

    GUID ifGuid = pIfList->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(pIfList);

    std::wstring profile_xml = BuildEnterpriseProfileXml(ssid);
    DWORD reason = 0;
    DWORD profile_flags = 0;  // All-user profile
    DWORD err = WlanSetProfile(wlan.handle, &ifGuid, profile_flags, profile_xml.c_str(),
                               nullptr, TRUE, nullptr, &reason);
    if (err == ERROR_ACCESS_DENIED) {
        profile_flags = WLAN_PROFILE_USER;
        err = WlanSetProfile(wlan.handle, &ifGuid, profile_flags, profile_xml.c_str(),
                             nullptr, TRUE, nullptr, &reason);
    }
    if (err != ERROR_SUCCESS) {
        out_message = L"写入 802.1X 配置文件失败 (错误码 " + std::to_wstring(err) + L", " + FormatReasonCode(reason) + L")";
        return false;
    }

    std::wstring user_xml = BuildPeapUserCredentialsXml(username, password, domain);
    DWORD eap_err = WlanSetProfileEapXmlUserData(wlan.handle, &ifGuid, ssid.c_str(),
                                                 0, user_xml.c_str(), nullptr);
    if (eap_err != ERROR_SUCCESS) {
        // Also try setting for all users if per-user fails
        eap_err = WlanSetProfileEapXmlUserData(wlan.handle, &ifGuid, ssid.c_str(),
                                               WLAN_SET_EAPHOST_DATA_ALL_USERS, user_xml.c_str(), nullptr);
    }
    if (eap_err != ERROR_SUCCESS) {
        out_message = L"设置 802.1X 账号密码凭据失败 (错误码 " + std::to_wstring(eap_err) + L")";
        return false;
    }

    DOT11_SSID dot11_ssid = WideToDot11Ssid(ssid);
    WLAN_CONNECTION_PARAMETERS conn_params = {};
    conn_params.wlanConnectionMode = wlan_connection_mode_profile;
    conn_params.strProfile = ssid.c_str();
    conn_params.pDot11Ssid = &dot11_ssid;
    conn_params.pDesiredBssidList = nullptr;
    conn_params.dot11BssType = dot11_BSS_type_infrastructure;
    conn_params.dwFlags = 0;

    err = WlanConnect(wlan.handle, &ifGuid, &conn_params, nullptr);
    if (err != ERROR_SUCCESS) {
        out_message = L"发起 802.1X 连接请求失败 (错误码 " + std::to_wstring(err) + L")";
        return false;
    }

    if (WaitUntilConnected(ssid, 12000)) {
        out_message = L"已成功通过 802.1X 认证并连接至 [" + ssid + L"]";
        return true;
    }

    out_message = L"已发送 802.1X 连接请求，但等待关联超时（请检查信号或账号密码）";
    return false;
}

bool ConnectOpenOrPsk(const std::wstring& ssid,
                      const std::wstring& psk,
                      bool is_open,
                      std::wstring& out_message) {
    if (ssid.empty()) {
        out_message = L"SSID 不能为空";
        return false;
    }
    if (!is_open && psk.size() < 8) {
        out_message = L"WPA2 预共享密钥长度至少需要 8 位";
        return false;
    }

    // If already connected to this SSID, skip re-associating
    WifiConnectionState cur = GetConnectionState();
    if (cur.is_connected && cur.current_ssid == ssid) {
        out_message = L"当前已连接至 Wi-Fi [" + ssid + L"]";
        return true;
    }

    ScopedWlanHandle wlan;
    if (!wlan.valid()) {
        out_message = L"无法打开 Windows WLAN 服务句柄";
        return false;
    }

    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    if (WlanEnumInterfaces(wlan.handle, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList || pIfList->dwNumberOfItems == 0) {
        if (pIfList) WlanFreeMemory(pIfList);
        out_message = L"未检测到可用的无线网卡接口";
        return false;
    }

    GUID ifGuid = pIfList->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(pIfList);

    std::wstring profile_xml = BuildOpenOrPskProfileXml(ssid, psk, is_open);
    DWORD reason = 0;
    DWORD err = WlanSetProfile(wlan.handle, &ifGuid, 0, profile_xml.c_str(),
                               nullptr, TRUE, nullptr, &reason);
    if (err == ERROR_ACCESS_DENIED) {
        err = WlanSetProfile(wlan.handle, &ifGuid, WLAN_PROFILE_USER, profile_xml.c_str(),
                             nullptr, TRUE, nullptr, &reason);
    }
    if (err != ERROR_SUCCESS) {
        out_message = L"写入 Wi-Fi 配置文件失败 (错误码 " + std::to_wstring(err) + L", " + FormatReasonCode(reason) + L")";
        return false;
    }

    DOT11_SSID dot11_ssid = WideToDot11Ssid(ssid);
    WLAN_CONNECTION_PARAMETERS conn_params = {};
    conn_params.wlanConnectionMode = wlan_connection_mode_profile;
    conn_params.strProfile = ssid.c_str();
    conn_params.pDot11Ssid = &dot11_ssid;
    conn_params.pDesiredBssidList = nullptr;
    conn_params.dot11BssType = dot11_BSS_type_infrastructure;
    conn_params.dwFlags = 0;

    err = WlanConnect(wlan.handle, &ifGuid, &conn_params, nullptr);
    if (err != ERROR_SUCCESS) {
        out_message = L"发起 Wi-Fi 连接失败 (错误码 " + std::to_wstring(err) + L")";
        return false;
    }

    if (WaitUntilConnected(ssid, 10000)) {
        out_message = L"已成功关联至热点 [" + ssid + L"]";
        return true;
    }

    out_message = L"关联热点 [" + ssid + L"] 超时";
    return false;
}

bool Disconnect(std::wstring& out_message) {
    ScopedWlanHandle wlan;
    if (!wlan.valid()) {
        out_message = L"无法打开 Windows WLAN 服务句柄";
        return false;
    }

    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    if (WlanEnumInterfaces(wlan.handle, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList || pIfList->dwNumberOfItems == 0) {
        if (pIfList) WlanFreeMemory(pIfList);
        out_message = L"未检测到可用的无线网卡接口";
        return false;
    }

    GUID ifGuid = pIfList->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(pIfList);

    DWORD err = WlanDisconnect(wlan.handle, &ifGuid, nullptr);
    if (err == ERROR_SUCCESS) {
        out_message = L"已断开当前 Wi-Fi 连接";
        return true;
    }
    out_message = L"断开 Wi-Fi 失败 (错误码 " + std::to_wstring(err) + L")";
    return false;
}

#elif !defined(__APPLE__)  // Linux implementation via NetworkManager (nmcli)

namespace {

std::string DetectLinuxWifiInterface() {
    std::string out = utils::RunCommand("nmcli -t -f DEVICE,TYPE device");
    std::istringstream iss(out);
    std::string line;
    while (std::getline(iss, line)) {
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string dev = line.substr(0, colon);
            std::string type = utils::TrimUtf8(line.substr(colon + 1));
            if (type == "wifi") return dev;
        }
    }
    return "";
}

}  // namespace

WifiConnectionState GetConnectionState() {
    WifiConnectionState state;
    std::string ifname = DetectLinuxWifiInterface();
    if (ifname.empty()) return state;

    state.has_adapter = true;
    state.adapter_name = utils::Utf8ToWide(ifname);

    std::string out = utils::RunCommand("nmcli -t -f ACTIVE,SSID,SIGNAL dev wifi");
    std::istringstream iss(out);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("yes:", 0) == 0) {
            std::string rest = line.substr(4);
            size_t last_colon = rest.rfind(':');
            if (last_colon != std::string::npos) {
                std::string ssid = rest.substr(0, last_colon);
                std::string sig = utils::TrimUtf8(rest.substr(last_colon + 1));
                state.is_connected = true;
                state.current_ssid = utils::Utf8ToWide(ssid);
                try {
                    state.signal_quality = std::stoi(sig);
                } catch (...) {
                    state.signal_quality = 80;
                }
                break;
            }
        }
    }
    return state;
}

std::vector<WifiNetworkInfo> ScanNetworks(bool trigger_active_scan) {
    std::vector<WifiNetworkInfo> results;
    std::string rescan_flag = trigger_active_scan ? "--rescan yes" : "--rescan auto";
    std::string out = utils::RunCommand("nmcli -t -f SSID,SIGNAL,SECURITY dev wifi list " + rescan_flag);

    std::map<std::wstring, WifiNetworkInfo> best_by_ssid;
    std::istringstream iss(out);
    std::string line;
    while (std::getline(iss, line)) {
        std::string trimmed = utils::TrimUtf8(line);
        if (trimmed.empty()) continue;

        size_t last_colon = trimmed.rfind(':');
        if (last_colon == std::string::npos || last_colon == 0) continue;
        size_t mid_colon = trimmed.rfind(':', last_colon - 1);
        if (mid_colon == std::string::npos) continue;

        std::string ssid_utf8 = trimmed.substr(0, mid_colon);
        std::string sig_str = trimmed.substr(mid_colon + 1, last_colon - mid_colon - 1);
        std::string sec_str = trimmed.substr(last_colon + 1);

        if (ssid_utf8.empty()) continue;
        std::wstring ssid = utils::Utf8ToWide(ssid_utf8);

        WifiNetworkInfo info;
        info.ssid = ssid;
        try {
            info.signal_quality = std::stoi(sig_str);
        } catch (...) {
            info.signal_quality = 50;
        }

        if (sec_str.empty() || sec_str == "--") {
            info.is_secure = false;
            info.is_8021x = false;
            info.auth_desc = L"开放网络 (Portal)";
        } else if (sec_str.find("802.1X") != std::string::npos) {
            info.is_secure = true;
            info.is_8021x = true;
            info.auth_desc = L"802.1X 企业认证";
        } else {
            info.is_secure = true;
            info.is_8021x = false;
            info.auth_desc = utils::Utf8ToWide(sec_str);
        }

        auto it = best_by_ssid.find(ssid);
        if (it == best_by_ssid.end() || info.signal_quality > it->second.signal_quality) {
            best_by_ssid[ssid] = info;
        }
    }

    for (auto& kv : best_by_ssid) {
        results.push_back(kv.second);
    }
    std::sort(results.begin(), results.end(), [](const WifiNetworkInfo& a, const WifiNetworkInfo& b) {
        return a.signal_quality > b.signal_quality;
    });
    return results;
}

bool ConnectEnterprise8021X(const std::wstring& ssid,
                            const std::wstring& username,
                            const std::wstring& password,
                            const std::wstring& domain,
                            std::wstring& out_message) {
    if (ssid.empty() || username.empty()) {
        out_message = L"SSID 与 802.1X 认证账号不能为空";
        return false;
    }

    std::string ifname = DetectLinuxWifiInterface();
    if (ifname.empty()) {
        out_message = L"未检测到可用的 Linux 无线网卡接口 (nmcli)";
        return false;
    }

    std::string ssid_utf8 = utils::WideToUtf8(ssid);
    std::string con_name = "AutoWiFi-" + ssid_utf8;

    // Delete any existing connection profile with the same name first
    utils::RunCommand("nmcli connection delete " + utils::ShellEscape(con_name));

    std::string cmd = "nmcli connection add type wifi ifname " + utils::ShellEscape(ifname) +
                      " con-name " + utils::ShellEscape(con_name) +
                      " ssid " + utils::ShellEscape(ssid_utf8) +
                      " wifi-sec.key-mgmt wpa-eap" +
                      " 802-1x.eap peap" +
                      " 802-1x.phase2-auth mschapv2" +
                      " 802-1x.identity " + utils::ShellEscape(utils::WideToUtf8(username)) +
                      " 802-1x.password " + utils::ShellEscape(utils::WideToUtf8(password));
    if (!domain.empty()) {
        cmd += " 802-1x.domain-suffix-match " + utils::ShellEscape(utils::WideToUtf8(domain));
    }

    int code = 0;
    std::string out = utils::RunCommand(cmd, &code);
    if (code != 0) {
        out_message = L"创建 NetworkManager 802.1X 配置失败: " + utils::Trim(utils::Utf8ToWide(out));
        return false;
    }

    out = utils::RunCommand("nmcli connection up " + utils::ShellEscape(con_name), &code);
    if (code == 0) {
        out_message = L"已成功通过 802.1X 认证并连接至 [" + ssid + L"]";
        return true;
    }

    out_message = L"激活 802.1X 连接失败: " + utils::Trim(utils::Utf8ToWide(out));
    return false;
}

bool ConnectOpenOrPsk(const std::wstring& ssid,
                      const std::wstring& psk,
                      bool is_open,
                      std::wstring& out_message) {
    if (ssid.empty()) {
        out_message = L"SSID 不能为空";
        return false;
    }

    WifiConnectionState cur = GetConnectionState();
    if (cur.is_connected && cur.current_ssid == ssid) {
        out_message = L"当前已连接至 Wi-Fi [" + ssid + L"]";
        return true;
    }

    std::string cmd = "nmcli device wifi connect " + utils::ShellEscape(utils::WideToUtf8(ssid));
    if (!is_open && !psk.empty()) {
        cmd += " password " + utils::ShellEscape(utils::WideToUtf8(psk));
    }

    int code = 0;
    std::string out = utils::RunCommand(cmd, &code);
    if (code == 0) {
        out_message = L"已成功关联至热点 [" + ssid + L"]";
        return true;
    }

    out_message = L"关联热点失败: " + utils::Trim(utils::Utf8ToWide(out));
    return false;
}

bool Disconnect(std::wstring& out_message) {
    std::string ifname = DetectLinuxWifiInterface();
    if (ifname.empty()) {
        out_message = L"未检测到可用的无线网卡接口";
        return false;
    }
    int code = 0;
    std::string out = utils::RunCommand("nmcli device disconnect " + utils::ShellEscape(ifname), &code);
    if (code == 0) {
        out_message = L"已断开当前 Wi-Fi 连接";
        return true;
    }
    out_message = L"断开 Wi-Fi 失败: " + utils::Trim(utils::Utf8ToWide(out));
    return false;
}

#endif

}  // namespace wifi
