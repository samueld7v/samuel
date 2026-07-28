using System;
using System.Net.Http;
using System.Text;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Management;
using System.Text.Json;
using System.Threading.Tasks;
using System.Collections.Generic;

namespace KeyAuth
{
    public class HardwareInfo
    {
        public string MotherboardUUID { get; set; }
        public string CpuID { get; set; }
        public string DiskSerial { get; set; }
        public string MacAddress { get; set; }

        public string GetCombinedHWID()
        {
            string raw = $"{MotherboardUUID}|{CpuID}|{DiskSerial}|{MacAddress}";
            using (var sha = SHA256.Create())
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(raw));
                return BitConverter.ToString(bytes).Replace("-", "").ToLower();
            }
        }
    }

    public class KeyAuthClient
    {
        private readonly string _apiUrl;
        private readonly string _apiKey;
        private readonly HttpClient _http;
        private string _sessionToken;

        public KeyAuthClient(string apiUrl, string apiKey)
        {
            _apiUrl = apiUrl.TrimEnd('/');
            _apiKey = apiKey;
            _http = new HttpClient();
            _http.DefaultRequestHeaders.Add("X-API-Key", _apiKey);
        }

        public static HardwareInfo CollectHardwareInfo()
        {
            var info = new HardwareInfo();
            try
            {
                using (var mos = new ManagementObjectSearcher("SELECT SerialNumber FROM Win32_BaseBoard"))
                {
                    foreach (var o in mos.Get())
                        info.MotherboardUUID = o["SerialNumber"]?.ToString() ?? "";
                }
            }
            catch { info.MotherboardUUID = "UNKNOWN_MB"; }

            try
            {
                using (var mos = new ManagementObjectSearcher("SELECT ProcessorId FROM Win32_Processor"))
                {
                    foreach (var o in mos.Get())
                        info.CpuID = o["ProcessorId"]?.ToString() ?? "";
                }
            }
            catch { info.CpuID = "UNKNOWN_CPU"; }

            try
            {
                using (var mos = new ManagementObjectSearcher("SELECT SerialNumber FROM Win32_DiskDrive"))
                {
                    foreach (var o in mos.Get())
                    {
                        info.DiskSerial = o["SerialNumber"]?.ToString()?.Trim() ?? "";
                        if (!string.IsNullOrEmpty(info.DiskSerial)) break;
                    }
                }
            }
            catch { info.DiskSerial = "UNKNOWN_DISK"; }

            try
            {
                using (var mos = new ManagementObjectSearcher("SELECT MACAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"))
                {
                    foreach (var o in mos.Get())
                    {
                        info.MacAddress = o["MACAddress"]?.ToString() ?? "";
                        if (!string.IsNullOrEmpty(info.MacAddress)) break;
                    }
                }
            }
            catch { info.MacAddress = "UNKNOWN_MAC"; }

            return info;
        }

        public async Task<AuthResult> Authenticate(string key)
        {
            var hwid = CollectHardwareInfo();
            var payload = new { key, hwid = hwid.GetCombinedHWID() };

            var json = JsonSerializer.Serialize(payload);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            try
            {
                var response = await _http.PostAsync($"{_apiUrl}/auth/handshake", content);
                var body = await response.Content.ReadAsStringAsync();
                var result = JsonSerializer.Deserialize<AuthResult>(body);

                if (result != null && result.ok)
                {
                    _sessionToken = result.sessionToken;
                }
                return result;
            }
            catch (Exception ex)
            {
                return new AuthResult { ok = false, error = ex.Message };
            }
        }

        public async Task<VerifyResult> VerifySession()
        {
            if (string.IsNullOrEmpty(_sessionToken))
                return new VerifyResult { valid = false };

            var request = new HttpRequestMessage(HttpMethod.Post, $"{_apiUrl}/auth/verify");
            request.Headers.Add("X-Session-Token", _sessionToken);

            try
            {
                var response = await _http.SendAsync(request);
                var body = await response.Content.ReadAsStringAsync();
                return JsonSerializer.Deserialize<VerifyResult>(body);
            }
            catch
            {
                return new VerifyResult { valid = false };
            }
        }
    }

    public class AuthResult
    {
        public bool ok { get; set; }
        public string sessionToken { get; set; }
        public string expiresAt { get; set; }
        public string planType { get; set; }
        public string serverTime { get; set; }
        public string error { get; set; }
    }

    public class VerifyResult
    {
        public bool valid { get; set; }
        public string expiresAt { get; set; }
        public long timeLeftMs { get; set; }
        public string planType { get; set; }
        public string error { get; set; }
    }
}
