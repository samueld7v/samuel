#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <windows.h>
#include <intrin.h>
#include <comdef.h>
#include <Wbemidl.h>
#include <winhttp.h>
#include <nlohmann/json.hpp>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "winhttp.lib")

using json = nlohmann::json;

class HWIDCollector {
public:
    static std::string GetMotherboardSerial() {
        return QueryWMI("Win32_BaseBoard", "SerialNumber");
    }

    static std::string GetCPUID() {
        return QueryWMI("Win32_Processor", "ProcessorId");
    }

    static std::string GetDiskSerial() {
        return QueryWMI("Win32_DiskDrive", "SerialNumber");
    }

    static std::string GetMACAddress() {
        return QueryWMI("Win32_NetworkAdapterConfiguration", "MACAddress",
            "IPEnabled=True");
    }

    static std::string GetCombinedHWID() {
        std::string raw = GetMotherboardSerial() + "|" +
                          GetCPUID() + "|" +
                          GetDiskSerial() + "|" +
                          GetMACAddress();
        return SHA256(raw);
    }

private:
    static std::string QueryWMI(const std::string& className,
                                const std::string& property,
                                const std::string& where = "") {
        std::string result = "UNKNOWN";
        HRESULT hres;

        hres = CoInitializeEx(0, COINIT_MULTITHREADED);
        if (FAILED(hres)) return result;

        hres = CoInitializeSecurity(NULL, -1, NULL, NULL,
            RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
            NULL, EOAC_NONE, NULL);

        IWbemLocator* pLoc = NULL;
        hres = CoCreateInstance(CLSID_WbemLocator, 0,
            CLSCTX_INPROC_SERVER, IID_IWbemLocator,
            (LPVOID*)&pLoc);
        if (FAILED(hres)) { CoUninitialize(); return result; }

        IWbemServices* pSvc = NULL;
        hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL,
            0, NULL, 0, 0, &pSvc);
        if (FAILED(hres)) { pLoc->Release(); CoUninitialize(); return result; }

        hres = CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

        std::wstring wQuery = L"SELECT " + std::wstring(property.begin(), property.end()) +
                              L" FROM " + std::wstring(className.begin(), className.end());
        if (!where.empty()) {
            wQuery += L" WHERE " + std::wstring(where.begin(), where.end());
        }

        IEnumWbemClassObject* pEnumerator = NULL;
        hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t(wQuery.c_str()),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            NULL, &pEnumerator);
        if (SUCCEEDED(hres)) {
            IWbemClassObject* pclsObj = NULL;
            ULONG uReturn = 0;
            if (pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn) == S_OK) {
                VARIANT vtProp;
                hres = pclsObj->Get(property.c_str(), 0, &vtProp, 0, 0);
                if (SUCCEEDED(hres) && vtProp.vt == VT_BSTR) {
                    std::wstring ws(vtProp.bstrVal);
                    result = std::string(ws.begin(), ws.end());
                    VariantClear(&vtProp);
                }
                pclsObj->Release();
            }
            pEnumerator->Release();
        }

        pSvc->Release();
        pLoc->Release();
        CoUninitialize();

        for (auto& c : result) if (c == ' ') c = '_';
        return result.empty() ? "UNKNOWN" : result;
    }

    static std::string SHA256(const std::string& str) {
        HCRYPTPROV hProv;
        HCRYPTHASH hHash;
        BYTE hash[32];
        DWORD hashLen = 32;

        CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
        CryptHashData(hHash, (BYTE*)str.c_str(), str.length(), 0);
        CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0);
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);

        std::stringstream ss;
        for (DWORD i = 0; i < hashLen; i++)
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
        return ss.str();
    }
};

class AntiDebug {
public:
    static void Check() {
        if (IsDebuggerPresent()) {
            std::cout << "Debugger detected!" << std::endl;
            exit(-1);
        }
        BOOL isRemote = FALSE;
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &isRemote);
        if (isRemote) {
            std::cout << "Remote debugger detected!" << std::endl;
            exit(-1);
        }
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (ntdll) {
            FARPROC dbgBreak = GetProcAddress(ntdll, "DbgBreakPoint");
            if (dbgBreak && *(BYTE*)dbgBreak != 0xCC) {
                std::cout << "NtDll integrity check failed!" << std::endl;
                exit(-1);
            }
        }
    }
};

class KeyAuthClient {
public:
    KeyAuthClient(const std::string& apiUrl, const std::string& apiKey)
        : m_apiUrl(apiUrl), m_apiKey(apiKey) {}

    bool Authenticate(const std::string& key) {
        AntiDebug::Check();

        std::string hwid = HWIDCollector::GetCombinedHWID();
        json payload = { {"key", key}, {"hwid", hwid} };
        std::string body = payload.dump();

        std::string response = HttpPost("/api/auth/handshake", body);

        try {
            json resp = json::parse(response);
            if (resp.contains("ok") && resp["ok"].get<bool>()) {
                m_sessionToken = resp["sessionToken"].get<std::string>();
                m_expiresAt = resp["expiresAt"].get<std::string>();
                m_planType = resp["planType"].get<std::string>();
                return true;
            }
            m_lastError = resp.value("error", "Unknown error");
        } catch (...) {
            m_lastError = "Invalid server response";
        }
        return false;
    }

    bool VerifySession() {
        if (m_sessionToken.empty()) return false;

        HINTERNET hSession = WinHttpOpen(L"KeyAuth/1.0",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
        if (!hSession) return false;

        HINTERNET hConnect = WinHttpConnect(hSession, L"localhost",
            INTERNET_DEFAULT_HTTP_PORT, 0);
        if (!hConnect) { WinHttpCloseHandle(hSession); return false; }

        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST",
            L"/api/auth/verify", NULL, NULL, NULL, 0);
        if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return false; }

        std::wstring authHeader = L"X-Session-Token: " +
            std::wstring(m_sessionToken.begin(), m_sessionToken.end());
        WinHttpAddRequestHeaders(hRequest, authHeader.c_str(), -1,
            WINHTTP_ADDREQ_FLAG_ADD);

        WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            NULL, 0, 0, 0);
        WinHttpReceiveResponse(hRequest, NULL);

        DWORD size = 0;
        WinHttpQueryDataAvailable(hRequest, &size);
        std::string response(size, '\0');
        DWORD read = 0;
        WinHttpReadData(hRequest, &response[0], size, &read);

        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);

        try {
            json resp = json::parse(response);
            return resp.value("valid", false);
        } catch (...) {
            return false;
        }
    }

    std::string GetLastError() { return m_lastError; }
    std::string GetPlanType() { return m_planType; }
    std::string GetExpiresAt() { return m_expiresAt; }

private:
    std::string HttpPost(const std::string& path, const std::string& body) {
        std::string host = "localhost";
        int port = 3000;

        HINTERNET hSession = WinHttpOpen(L"KeyAuth/1.0",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
        HINTERNET hConnect = WinHttpConnect(hSession,
            std::wstring(host.begin(), host.end()).c_str(), port, 0);
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST",
            std::wstring(path.begin(), path.end()).c_str(), NULL, NULL, NULL, 0);

        std::wstring headers = L"Content-Type: application/json\r\nX-API-Key: " +
            std::wstring(m_apiKey.begin(), m_apiKey.end());

        WinHttpAddRequestHeaders(hRequest, headers.c_str(), -1,
            WINHTTP_ADDREQ_FLAG_ADD);

        WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            (void*)body.c_str(), body.length(), body.length(), 0);
        WinHttpReceiveResponse(hRequest, NULL);

        DWORD size = 0;
        WinHttpQueryDataAvailable(hRequest, &size);
        std::string response(size, '\0');
        DWORD read = 0;
        WinHttpReadData(hRequest, &response[0], size, &read);

        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);

        return response;
    }

    std::string m_apiUrl, m_apiKey, m_sessionToken, m_lastError;
    std::string m_expiresAt, m_planType;
};

int main() {
    KeyAuthClient client("http://localhost:3000", "sua-api-key-aqui");

    std::cout << "=== KeyAuth Client (C++) ===" << std::endl;
    std::cout << "HWID: " << HWIDCollector::GetCombinedHWID().substr(0, 16) << "..." << std::endl;

    std::cout << "Digite sua chave: ";
    std::string key;
    std::getline(std::cin, key);

    if (client.Authenticate(key)) {
        std::cout << "=== AUTENTICADO ===" << std::endl;
        std::cout << "Plano: " << client.GetPlanType() << std::endl;
        std::cout << "Expira: " << client.GetExpiresAt() << std::endl;

        if (client.VerifySession()) {
            std::cout << "Sessao verificada com sucesso!" << std::endl;
        } else {
            std::cout << "Falha na verificacao da sessao." << std::endl;
        }
    } else {
        std::cout << "FALHA: " << client.GetLastError() << std::endl;
    }

    system("pause");
    return 0;
}
