#include "portal_auth.h"
#include "utils.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#elif defined(USE_LIBCURL)
#include <curl/curl.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <vector>

namespace portal {

namespace {

std::wstring ExtractRedirectFromHtml(const std::string& html) {
    // Check common patterns in captive portal HTML stubs:
    // 1. url=http... or URL='http...'
    // 2. location.href="http..." or location.replace("http...")
    const char* patterns[] = {"url=", "URL=", "location.href=", "location.replace("};
    for (const char* pat : patterns) {
        size_t pos = html.find(pat);
        if (pos != std::string::npos) {
            pos += std::strlen(pat);
            while (pos < html.size() && (html[pos] == ' ' || html[pos] == '\'' || html[pos] == '"')) {
                ++pos;
            }
            size_t end = pos;
            while (end < html.size() && html[end] != '\'' && html[end] != '"' &&
                   html[end] != '>' && html[end] != ' ' && html[end] != ';' && html[end] != ')') {
                ++end;
            }
            if (end > pos) {
                std::string candidate = html.substr(pos, end - pos);
                if (candidate.rfind("http://", 0) == 0 || candidate.rfind("https://", 0) == 0) {
                    return utils::Utf8ToWide(candidate);
                }
            }
        }
    }
    return L"";
}

void ReplaceAll(std::string& str, const std::string& from, const std::string& to) {
    if (from.empty()) return;
    size_t start_pos = 0;
    while ((start_pos = str.find(from, start_pos)) != std::string::npos) {
        str.replace(start_pos, from.length(), to);
        start_pos += to.length();
    }
}

// Reproduces logic_new.js do_encrypt_rc4(src, auth_tag) from the 1.1.1.9 Sangfor portal:
// RC4 with key = auth_tag (ASCII), XOR each UTF-16 code unit of src with the keystream byte,
// then format each result with toString(16) (padded to 2 digits only when it is 1 digit).
std::string Rc4JsHex(const std::wstring& plain, const std::string& key) {
    std::vector<uint16_t> units;
    units.reserve(plain.size());
    for (wchar_t wc : plain) {
        uint32_t cp = static_cast<uint32_t>(wc);
#ifdef _WIN32
        units.push_back(static_cast<uint16_t>(cp));
#else
        if (cp >= 0x10000) {
            cp -= 0x10000;
            units.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
            units.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            units.push_back(static_cast<uint16_t>(cp));
        }
#endif
    }

    unsigned char s[256];
    for (int i = 0; i < 256; ++i) s[i] = static_cast<unsigned char>(i);
    int j = 0;
    const size_t key_len = key.size();
    for (int i = 0; i < 256; ++i) {
        j = (j + s[i] + static_cast<unsigned char>(key[i % key_len])) & 0xFF;
        std::swap(s[i], s[j]);
    }
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(units.size() * 2);
    int i = 0;
    j = 0;
    for (uint16_t u : units) {
        i = (i + 1) & 0xFF;
        j = (j + s[i]) & 0xFF;
        std::swap(s[i], s[j]);
        unsigned char k = s[(s[i] + s[j]) & 0xFF];
        uint32_t x = static_cast<uint32_t>(u) ^ static_cast<uint32_t>(k);
        // JS: temp = x.toString(16); if (temp.length === 1) temp = '0' + temp;
        char buf[9];
        int n = 0;
        do {
            buf[n++] = kHex[x & 0xF];
            x >>= 4;
        } while (x > 0);
        if (n == 1) out.push_back('0');
        while (n > 0) out.push_back(buf[--n]);
    }
    return out;
}

std::string CurrentTimeMillisString() {
    using namespace std::chrono;
    auto ms = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    return std::to_string(static_cast<long long>(ms));
}

// Extract "scheme://host[:port]" from a full URL
std::string GetUrlOrigin(const std::string& url) {
    size_t scheme = url.find("://");
    if (scheme == std::string::npos) return "";
    size_t start = scheme + 3;
    size_t slash = url.find('/', start);
    if (slash == std::string::npos) return url;
    return url.substr(0, slash);
}

const char* kPortalBrowserUA =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
const wchar_t* kPortalBrowserUAW =
    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
const char* kPortalAcceptLanguage = "zh-CN,zh;q=0.9,zh-TW;q=0.8,zh-HK;q=0.7,en-US;q=0.6,en;q=0.5";

void BuildPortalPayload(const AppConfig& cfg,
                        const std::wstring& target_url,
                        std::string& out_final_url,
                        std::string& out_post_body,
                        std::string& out_content_type) {
    std::string user_utf8 = utils::WideToUtf8(cfg.username);
    std::string pass_utf8 = utils::WideToUtf8(cfg.password);
    std::string user_field = utils::WideToUtf8(cfg.portal_user_field.empty() ? L"userName" : cfg.portal_user_field);
    std::string pass_field = utils::WideToUtf8(cfg.portal_pass_field.empty() ? L"pwd" : cfg.portal_pass_field);
    std::string extra_utf8 = utils::WideToUtf8(cfg.portal_extra_params);

    std::string url_utf8 = utils::WideToUtf8(target_url);
    ReplaceAll(url_utf8, "{username}", utils::UrlEncode(user_utf8));
    ReplaceAll(url_utf8, "{password}", utils::UrlEncode(pass_utf8));
    ReplaceAll(extra_utf8, "{username}", utils::UrlEncode(user_utf8));
    ReplaceAll(extra_utf8, "{password}", utils::UrlEncode(pass_utf8));

    std::string form_query = utils::UrlEncode(user_field) + "=" + utils::UrlEncode(user_utf8) +
                             "&" + utils::UrlEncode(pass_field) + "=" + utils::UrlEncode(pass_utf8);
    if (!extra_utf8.empty()) {
        if (extra_utf8[0] != '&') form_query += "&";
        form_query += extra_utf8;
    }

    out_post_body.clear();
    out_content_type.clear();

    if (cfg.portal_method == PortalMethod::GET_QUERY) {
        if (url_utf8.find('?') == std::string::npos) {
            url_utf8 += "?" + form_query;
        } else {
            url_utf8 += "&" + form_query;
        }
    } else if (cfg.portal_method == PortalMethod::POST_FORM) {
        out_content_type = "application/x-www-form-urlencoded; charset=UTF-8";
        out_post_body = form_query;
    } else if (cfg.portal_method == PortalMethod::POST_JSON) {
        out_content_type = "application/json; charset=UTF-8";
        std::ostringstream js;
        js << "{\"" << utils::EscapeJson(user_field) << "\":\"" << utils::EscapeJson(user_utf8) << "\","
           << "\"" << utils::EscapeJson(pass_field) << "\":\"" << utils::EscapeJson(pass_utf8) << "\"";
        if (!extra_utf8.empty()) {
            std::istringstream iss(extra_utf8);
            std::string kv;
            while (std::getline(iss, kv, '&')) {
                size_t eq = kv.find('=');
                if (eq != std::string::npos) {
                    std::string k = kv.substr(0, eq);
                    std::string v = kv.substr(eq + 1);
                    js << ",\"" << utils::EscapeJson(k) << "\":\"" << utils::EscapeJson(v) << "\"";
                }
            }
        }
        js << "}";
        out_post_body = js.str();
    } else if (cfg.portal_method == PortalMethod::SANGFOR_RC4_POST) {
        // Sangfor AC portal: pwd = RC4_hex(plain_password, auth_tag), auth_tag = current Unix time in ms.
        // Field names are fixed by the portal JS (onPwdLogin): userName / pwd / auth_tag / rememberPwd.
        (void)user_field;
        (void)pass_field;
        out_content_type = "application/x-www-form-urlencoded; charset=UTF-8";
        std::string auth_tag = CurrentTimeMillisString();
        std::string encrypted_pwd = Rc4JsHex(utils::Trim(cfg.password), auth_tag);
        out_post_body = "opr=pwdLogin&userName=" + utils::UrlEncode(user_utf8) + "&pwd=" + encrypted_pwd +
                        "&auth_tag=" + auth_tag + "&rememberPwd=0";
        if (!extra_utf8.empty()) {
            if (extra_utf8[0] != '&') out_post_body += "&";
            out_post_body += extra_utf8;
        }
    }

    out_final_url = url_utf8;
}

#ifdef _WIN32

struct ScopedWinHttp {
    HINTERNET h = nullptr;
    explicit ScopedWinHttp(HINTERNET handle = nullptr) : h(handle) {}
    ~ScopedWinHttp() {
        if (h) WinHttpCloseHandle(h);
    }
    operator HINTERNET() const { return h; }
    bool valid() const { return h != nullptr; }
};

std::string ReadResponseBody(HINTERNET hRequest, size_t max_bytes = 65536) {
    std::string body;
    DWORD dwSize = 0;
    while (WinHttpQueryDataAvailable(hRequest, &dwSize) && dwSize > 0) {
        if (body.size() + dwSize > max_bytes) {
            dwSize = static_cast<DWORD>(max_bytes - body.size());
        }
        if (dwSize == 0) break;
        std::vector<char> buf(dwSize);
        DWORD dwRead = 0;
        if (WinHttpReadData(hRequest, buf.data(), dwSize, &dwRead) && dwRead > 0) {
            body.append(buf.data(), dwRead);
        } else {
            break;
        }
        if (body.size() >= max_bytes) break;
    }
    return body;
}

#elif defined(USE_LIBCURL)

size_t CurlWriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    size_t total = size * nmemb;
    auto* str = static_cast<std::string*>(userp);
    if (str->size() + total <= 65536) {
        str->append(static_cast<const char*>(contents), total);
    }
    return total;
}

#endif

}  // namespace

#ifdef _WIN32

NetStatus CheckInternetState(std::wstring& out_redirect_url) {
    out_redirect_url.clear();

    ScopedWinHttp hSession(WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AutoWiFi/1.1",
                                       WINHTTP_ACCESS_TYPE_NO_PROXY,
                                       WINHTTP_NO_PROXY_NAME,
                                       WINHTTP_NO_PROXY_BYPASS, 0));
    if (!hSession.valid()) return NetStatus::OFFLINE;

    WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 3000);

    ScopedWinHttp hConnect(WinHttpConnect(hSession, L"www.msftconnecttest.com", INTERNET_DEFAULT_HTTP_PORT, 0));
    if (!hConnect.valid()) return NetStatus::OFFLINE;

    ScopedWinHttp hRequest(WinHttpOpenRequest(hConnect, L"GET", L"/connecttest.txt",
                                              nullptr, WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES,
                                              WINHTTP_FLAG_REFRESH));
    if (!hRequest.valid()) return NetStatus::OFFLINE;

    // Disable automatic redirects so we can catch 302 Captive Portal redirects
    DWORD disable_redirect = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_DISABLE_FEATURE, &disable_redirect, sizeof(disable_redirect));

    if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest, nullptr)) {
        return NetStatus::OFFLINE;
    }

    DWORD status_code = 0;
    DWORD size = sizeof(status_code);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &size, WINHTTP_NO_HEADER_INDEX);

    if (status_code >= 300 && status_code < 400) {
        DWORD loc_len = 0;
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                            nullptr, &loc_len, WINHTTP_NO_HEADER_INDEX);
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && loc_len > 0) {
            std::wstring loc(loc_len / sizeof(wchar_t), L'\0');
            if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                    &loc[0], &loc_len, WINHTTP_NO_HEADER_INDEX)) {
                if (!loc.empty() && loc.back() == L'\0') loc.pop_back();
                out_redirect_url = loc;
            }
        }
        return NetStatus::CAPTIVE_PORTAL;
    }

    std::string body = ReadResponseBody(hRequest, 8192);
    if (status_code == 200) {
        if (body.find("Microsoft Connect Test") != std::string::npos) {
            return NetStatus::ONLINE;
        }
        // Gateway returned HTTP 200 with HTML redirect page
        out_redirect_url = ExtractRedirectFromHtml(body);
        return NetStatus::CAPTIVE_PORTAL;
    }

    return NetStatus::OFFLINE;
}

bool LoginCaptivePortal(const AppConfig& cfg,
                        const std::wstring& detected_redirect_url,
                        std::wstring& out_message) {
    std::wstring target_url = utils::Trim(cfg.portal_url);
    if (target_url.empty()) {
        target_url = utils::Trim(detected_redirect_url);
    }
    if (target_url.empty()) {
        out_message = L"未配置 Portal 登录 URL，且未能自动探测到重定向地址";
        return false;
    }

    std::string url_utf8;
    std::string post_body;
    std::string content_type;
    BuildPortalPayload(cfg, target_url, url_utf8, post_body, content_type);

    std::wstring final_url = utils::Utf8ToWide(url_utf8);

    URL_COMPONENTS urlComp = {};
    urlComp.dwStructSize = sizeof(urlComp);
    wchar_t host[256] = {0};
    wchar_t path[2048] = {0};
    urlComp.lpszHostName = host;
    urlComp.dwHostNameLength = 256;
    urlComp.lpszUrlPath = path;
    urlComp.dwUrlPathLength = 2048;

    if (!WinHttpCrackUrl(final_url.c_str(), static_cast<DWORD>(final_url.size()), 0, &urlComp)) {
        out_message = L"Portal URL 格式无效: " + final_url;
        return false;
    }

    const wchar_t* session_ua = (cfg.portal_method == PortalMethod::SANGFOR_RC4_POST)
                                    ? kPortalBrowserUAW
                                    : L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AutoWiFi/1.1";
    ScopedWinHttp hSession(WinHttpOpen(session_ua,
                                       WINHTTP_ACCESS_TYPE_NO_PROXY,
                                       WINHTTP_NO_PROXY_NAME,
                                       WINHTTP_NO_PROXY_BYPASS, 0));
    if (!hSession.valid()) {
        out_message = L"初始化 WinHTTP 会话失败";
        return false;
    }

    WinHttpSetTimeouts(hSession, 5000, 5000, 5000, 5000);

    ScopedWinHttp hConnect(WinHttpConnect(hSession, host, urlComp.nPort, 0));
    if (!hConnect.valid()) {
        out_message = std::wstring(L"无法连接到认证服务器: ") + host;
        return false;
    }

    const wchar_t* verb = (cfg.portal_method == PortalMethod::GET_QUERY) ? L"GET" : L"POST";
    DWORD req_flags = WINHTTP_FLAG_REFRESH;
    if (urlComp.nScheme == INTERNET_SCHEME_HTTPS) {
        req_flags |= WINHTTP_FLAG_SECURE;
    }

    std::wstring full_path = (path[0] != L'\0') ? path : L"/";
    ScopedWinHttp hRequest(WinHttpOpenRequest(hConnect, verb, full_path.c_str(),
                                              nullptr, WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES, req_flags));
    if (!hRequest.valid()) {
        out_message = L"创建 HTTP 认证请求失败";
        return false;
    }

    if (urlComp.nScheme == INTERNET_SCHEME_HTTPS) {
        DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                          SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                          SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
    }

    std::wstring headers;
    if (!content_type.empty()) {
        headers = L"Content-Type: " + utils::Utf8ToWide(content_type) + L"\r\n";
    }
    if (cfg.portal_method == PortalMethod::SANGFOR_RC4_POST) {
        bool https = (urlComp.nScheme == INTERNET_SCHEME_HTTPS);
        std::wstring origin = std::wstring(https ? L"https://" : L"http://") + host;
        if ((https && urlComp.nPort != 443) || (!https && urlComp.nPort != 80)) {
            origin += L":" + std::to_wstring(urlComp.nPort);
        }
        headers += L"X-Requested-With: XMLHttpRequest\r\n";
        headers += L"Accept: */*\r\n";
        headers += L"Accept-Language: " + utils::Utf8ToWide(kPortalAcceptLanguage) + L"\r\n";
        headers += L"Origin: " + origin + L"\r\n";
        headers += L"Referer: " + origin + L"/ac_portal/default/pc.html\r\n";
    }

    LPCWSTR hdr_ptr = headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str();
    LPVOID body_ptr = post_body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(post_body.data());
    DWORD body_len = static_cast<DWORD>(post_body.size());

    if (!WinHttpSendRequest(hRequest, hdr_ptr, static_cast<DWORD>(headers.size()),
                            body_ptr, body_len, body_len, 0) ||
        !WinHttpReceiveResponse(hRequest, nullptr)) {
        out_message = L"发送 Portal 认证请求失败 (错误码 " + std::to_wstring(GetLastError()) + L")";
        return false;
    }

    DWORD status_code = 0;
    DWORD sz = sizeof(status_code);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &sz, WINHTTP_NO_HEADER_INDEX);

    ReadResponseBody(hRequest, 16384);

    // Wait briefly and check if internet is now accessible
    utils::SleepMs(800);
    std::wstring dummy_redirect;
    NetStatus net = CheckInternetState(dummy_redirect);
    if (net == NetStatus::ONLINE) {
        out_message = L"网页 Portal 认证成功，外网已连通 (HTTP " + std::to_wstring(status_code) + L")";
        return true;
    }

    if (status_code >= 200 && status_code < 400) {
        out_message = L"Portal 请求已提交 (HTTP " + std::to_wstring(status_code) + L")，但外网探测仍被拦截，请检查字段配置或账号密码";
        return false;
    }

    out_message = L"Portal 认证服务器返回错误状态码: HTTP " + std::to_wstring(status_code);
    return false;
}

#elif defined(USE_LIBCURL)  // POSIX (macOS / Linux) with libcurl

NetStatus CheckInternetState(std::wstring& out_redirect_url) {
    out_redirect_url.clear();

    CURL* curl = curl_easy_init();
    if (!curl) return NetStatus::OFFLINE;

    std::string body;
    curl_easy_setopt(curl, CURLOPT_URL, "http://www.msftconnecttest.com/connecttest.txt");
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 AutoWiFi/1.1");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 4L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);

    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        curl_easy_cleanup(curl);
        return NetStatus::OFFLINE;
    }

    long status_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status_code);

    if (status_code >= 300 && status_code < 400) {
        char* redirect_url = nullptr;
        if (curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &redirect_url) == CURLE_OK && redirect_url) {
            out_redirect_url = utils::Utf8ToWide(redirect_url);
        }
        curl_easy_cleanup(curl);
        return NetStatus::CAPTIVE_PORTAL;
    }

    curl_easy_cleanup(curl);

    if (status_code == 200) {
        if (body.find("Microsoft Connect Test") != std::string::npos) {
            return NetStatus::ONLINE;
        }
        out_redirect_url = ExtractRedirectFromHtml(body);
        return NetStatus::CAPTIVE_PORTAL;
    }

    return NetStatus::OFFLINE;
}

bool LoginCaptivePortal(const AppConfig& cfg,
                        const std::wstring& detected_redirect_url,
                        std::wstring& out_message) {
    std::wstring target_url = utils::Trim(cfg.portal_url);
    if (target_url.empty()) {
        target_url = utils::Trim(detected_redirect_url);
    }
    if (target_url.empty()) {
        out_message = L"未配置 Portal 登录 URL，且未能自动探测到重定向地址";
        return false;
    }

    std::string final_url;
    std::string post_body;
    std::string content_type;
    BuildPortalPayload(cfg, target_url, final_url, post_body, content_type);

    CURL* curl = curl_easy_init();
    if (!curl) {
        out_message = L"初始化 libcurl 会话失败";
        return false;
    }

    std::string resp_body;
    struct curl_slist* headers = nullptr;
    if (!content_type.empty()) {
        std::string hdr = "Content-Type: " + content_type;
        headers = curl_slist_append(headers, hdr.c_str());
    }
    if (cfg.portal_method == PortalMethod::SANGFOR_RC4_POST) {
        headers = curl_slist_append(headers, "X-Requested-With: XMLHttpRequest");
        headers = curl_slist_append(headers, "Accept: */*");
        headers = curl_slist_append(headers, (std::string("Accept-Language: ") + kPortalAcceptLanguage).c_str());
        std::string origin = GetUrlOrigin(final_url);
        if (!origin.empty()) {
            headers = curl_slist_append(headers, ("Origin: " + origin).c_str());
            headers = curl_slist_append(headers, ("Referer: " + origin + "/ac_portal/default/pc.html").c_str());
        }
    }
    if (headers) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    }

    curl_easy_setopt(curl, CURLOPT_URL, final_url.c_str());
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     cfg.portal_method == PortalMethod::SANGFOR_RC4_POST ? kPortalBrowserUA
                                                                         : "Mozilla/5.0 AutoWiFi/1.1");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 6L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 4L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp_body);

    if (cfg.portal_method != PortalMethod::GET_QUERY) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(post_body.size()));
    }

    CURLcode res = curl_easy_perform(curl);
    long status_code = 0;
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status_code);
    }

    if (headers) curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        out_message = L"发送 Portal 认证请求失败: " + utils::Utf8ToWide(curl_easy_strerror(res));
        return false;
    }

    utils::SleepMs(800);
    std::wstring dummy_redirect;
    NetStatus net = CheckInternetState(dummy_redirect);
    if (net == NetStatus::ONLINE) {
        out_message = L"网页 Portal 认证成功，外网已连通 (HTTP " + std::to_wstring(status_code) + L")";
        return true;
    }

    if (status_code >= 200 && status_code < 400) {
        out_message = L"Portal 请求已提交 (HTTP " + std::to_wstring(status_code) + L")，但外网探测仍被拦截，请检查字段配置或账号密码";
        return false;
    }

    out_message = L"Portal 认证服务器返回错误状态码: HTTP " + std::to_wstring(status_code);
    return false;
}

#else  // POSIX fallback using curl CLI if compiled without libcurl headers

NetStatus CheckInternetState(std::wstring& out_redirect_url) {
    out_redirect_url.clear();
    int code = 0;
    std::string out = utils::RunCommand(
        "curl -s -i --max-time 4 http://www.msftconnecttest.com/connecttest.txt", &code);
    if (code != 0 || out.empty()) return NetStatus::OFFLINE;

    if (out.find("Microsoft Connect Test") != std::string::npos) {
        return NetStatus::ONLINE;
    }
    size_t loc_pos = out.find("Location:");
    if (loc_pos == std::string::npos) loc_pos = out.find("location:");
    if (loc_pos != std::string::npos) {
        size_t eol = out.find('\n', loc_pos);
        std::string url = utils::TrimUtf8(out.substr(loc_pos + 9, eol - (loc_pos + 9)));
        out_redirect_url = utils::Utf8ToWide(url);
        return NetStatus::CAPTIVE_PORTAL;
    }
    out_redirect_url = ExtractRedirectFromHtml(out);
    return NetStatus::CAPTIVE_PORTAL;
}

bool LoginCaptivePortal(const AppConfig& cfg,
                        const std::wstring& detected_redirect_url,
                        std::wstring& out_message) {
    std::wstring target_url = utils::Trim(cfg.portal_url);
    if (target_url.empty()) target_url = utils::Trim(detected_redirect_url);
    if (target_url.empty()) {
        out_message = L"未配置 Portal 登录 URL，且未能自动探测到重定向地址";
        return false;
    }

    std::string final_url, post_body, content_type;
    BuildPortalPayload(cfg, target_url, final_url, post_body, content_type);

    std::string cmd = "curl -s -k --max-time 6 ";
    if (cfg.portal_method == PortalMethod::SANGFOR_RC4_POST) {
        cmd += "-A " + utils::ShellEscape(kPortalBrowserUA) + " ";
        cmd += "-H " + utils::ShellEscape("X-Requested-With: XMLHttpRequest") + " ";
        cmd += "-H " + utils::ShellEscape("Accept: */*") + " ";
        cmd += "-H " + utils::ShellEscape(std::string("Accept-Language: ") + kPortalAcceptLanguage) + " ";
        std::string origin = GetUrlOrigin(final_url);
        if (!origin.empty()) {
            cmd += "-H " + utils::ShellEscape("Origin: " + origin) + " ";
            cmd += "-H " + utils::ShellEscape("Referer: " + origin + "/ac_portal/default/pc.html") + " ";
        }
    }
    if (cfg.portal_method != PortalMethod::GET_QUERY) {
        cmd += "-X POST -H " + utils::ShellEscape("Content-Type: " + content_type) +
               " --data-raw " + utils::ShellEscape(post_body) + " ";
    }
    cmd += utils::ShellEscape(final_url);

    int code = 0;
    utils::RunCommand(cmd, &code);
    if (code != 0) {
        out_message = L"调用 curl 发送 Portal 请求失败";
        return false;
    }

    utils::SleepMs(800);
    std::wstring dummy;
    if (CheckInternetState(dummy) == NetStatus::ONLINE) {
        out_message = L"网页 Portal 认证成功，外网已连通";
        return true;
    }
    out_message = L"Portal 请求已发送，但外网仍未连通";
    return false;
}

#endif

}  // namespace portal
