using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;



class Program
{

    private static void PrintColoredPair(string key, string value, ConsoleColor keyColor, ConsoleColor valueColor)
    {
        Console.ForegroundColor = keyColor;
        Console.Write(key.PadRight(28));
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write(": ");
        Console.ForegroundColor = valueColor;
        Console.WriteLine(value);
        Console.ResetColor();
    }


    private static readonly string[] ExtensionsToTest =
    {
    ".php", ".phtml", ".php3", ".php5", ".php4",
    ".aspx", ".asp", ".ashx", ".asmx", ".asax",
    ".jsp", ".jspa", ".do", ".action", ".class",
    ".cfm", ".cfc",
    ".pl", ".cgi",
    ".py", ".rb", ".go", ".js",
    ".shtml", ".html", ".htm", ".xhtml", "jsf",

	// Unique Config Extensions
	".config", ".conf", ".cfg", ".ini", ".settings",
    ".config.php", ".local.php", ".settings.php",
    ".htaccess", ".env",
    ".xml", ".json", ".yaml", ".yml",              

	// copies & forogtton old files
	".bak", ".old", ".backup", ".orig", ".new", ".tmp",
    ".inc", ".include", ".src", ".source",
    ".log", ".txt", ".readme", ".text",                       

	// DBs & Archives
	".sql", ".db", ".dat", ".mdb",
    ".mysql.txt", ".pgsql.txt", ".mysql-connect",
    ".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z",
    ".gz", ".cab", ".bin", ".exe", ".dll"
    };




    private static readonly HashSet<string> WafHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        // if i find new ones i will add them here
        "X-WA-Info", "X-Cnection", "X-Client-IP", "X-Client-Port", "X-FortiWeb-Tracking",
        "X-Iinfo", "cf-connecting-ip", "cf-ray", "x-amzn-waf-nouseragent",
        "x-amzn-waf-useragentbots", "x-amzn-waf-adminprotection", "X-Country-Code",
        "X-Sucuri-ID", "X-Sucuri-Cache",
        "X-Akamai-Transformed", "Akamai-Extension",
        "X-F5-Auth-Result", "X-F5",
        "X-Azure-Ref", "X-EdgeConnect-Mid",
        "server-timing", "x-barracuda-waf"
    };



    private static readonly CancellationTokenSource _scanCts = new();


    private static int _requestCount = 0;
    private static string _currentUserAgent = UserAgentManager.GetRandomUserAgent();
    private static string GetCurrentUserAgent()
    {
        if (_requestCount == 0)
        {
            _currentUserAgent = UserAgentManager.GetRandomUserAgent();
            _requestCount++;
            return _currentUserAgent;
        }

        _requestCount++;

        if (_requestCount % 20 == 0)
        {
            _currentUserAgent = UserAgentManager.GetRandomUserAgent();
        }

        return _currentUserAgent;
    }



    private static readonly string _proxyAddress = "http://127.0.0.1:8080";
    private static CookieContainer _cookieContainer = new();
    private static bool _useBurpProxy = false;
    private static HttpClient _httpClient = null!;




    private static string BuildUrl(Uri baseUri, string path)
    {

        if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return path;
        }

        return $"{baseUri.ToString().TrimEnd('/')}/{path.TrimStart('/')}";
    }





    private static void ApplyCookies(string cookieString, string targetUrl)
    {
        try
        {
            var uri = new Uri(targetUrl);
            var cookies = cookieString.Split(';');
            foreach (var cookie in cookies)
            {
                var parts = cookie.Split('=', 2);
                if (parts.Length == 2)
                {
                    _cookieContainer.Add(uri, new Cookie(parts[0].Trim(), parts[1].Trim()));
                }
            }
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[+] Cookies applied successfully!");
            Console.ResetColor();
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[-] Failed Applying Cookies: {ex.Message}");
            Console.ResetColor();
        }
    }





    private static bool wafDetected = false;
    private static string? detectedHeader = null;

    private static async Task<bool> TestConnection(Uri target)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"\n[*] Testing connection to target server {target}...");
        Console.ResetColor();

        TimeTracker tracker = TimeTracker.StartNew();

        HttpResponseMessage response;

        try
        {
            response = await _httpClient.GetAsync(target, _scanCts.Token);
        }
        catch (OperationCanceledException) when (_scanCts.IsCancellationRequested)
        {
            Console.WriteLine("\n[*] Connection test cancelled.");
            return false;
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\n[-] Connection test failed or the request was dropped/timed out in proxy!");
            Console.WriteLine($"[-] Error info: {ex.Message}");

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[*] Press any key to force start the scan job anyway, or Ctrl+C to abort...");
            Console.ResetColor();

            if (_scanCts.IsCancellationRequested)
                return false;

            Console.ReadKey(true);

            if (_scanCts.IsCancellationRequested)
                return false;

            return true;
        }

        using (response)
        {
            if (_scanCts.IsCancellationRequested)
                return false;

            wafDetected = false;
            detectedHeader = null;

            string[] proxyKeywords =
            {
            "varnish", "cloudflare", "akamai",
            "sucuri", "incapsula", "waf"
        };

            foreach (var header in response.Headers)
            {
                if (WafHeaders.Contains(header.Key))
                {
                    wafDetected = true;
                    detectedHeader = header.Key;
                    break;
                }
            }

            if (!wafDetected)
            {
                string rawHeadersText = response.ToString();

                foreach (var keyword in proxyKeywords)
                {
                    if (rawHeadersText.Contains(
                        keyword, StringComparison.OrdinalIgnoreCase))
                    {
                        wafDetected = true;
                        detectedHeader = $"Injected Header Value: {keyword}";
                        break;
                    }
                }
            }

            long elapsedMs = tracker.GetElapsedMs();

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine(
                $"[+] Connection established! Server response: {(int)response.StatusCode} {response.StatusCode}");
            Console.ResetColor();

            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.WriteLine($"[*] Response time: {elapsedMs}ms");
            Console.WriteLine();

            if (_scanCts.Token.WaitHandle.WaitOne(2000))
                return false;

            Console.ResetColor();

            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine(
                "\n.... . .--- / -.-. --- --- -.- .. . / ---... -.--.- [ SERVER HEADERS ] ... --- --- --- --- --- --- .--- .-\n");
            Console.ResetColor();

            foreach (var header in response.Headers)
            {
                if (_scanCts.IsCancellationRequested)
                    return false;

                PrintColoredPair(
                    header.Key,
                    string.Join(", ", header.Value),
                    ConsoleColor.DarkMagenta,
                    ConsoleColor.DarkYellow);
            }

            foreach (var header in response.Content.Headers)
            {
                if (_scanCts.IsCancellationRequested)
                    return false;

                PrintColoredPair(
                    header.Key,
                    string.Join(", ", header.Value),
                    ConsoleColor.DarkMagenta,
                    ConsoleColor.DarkYellow);
            }

            Console.WriteLine();

            if (_scanCts.Token.WaitHandle.WaitOne(2000))
                return false;

            if (_scanCts.IsCancellationRequested)
                return false;

            if (wafDetected)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"[!] Possible WAF/CDN detected ({detectedHeader})");

                if (_scanCts.Token.WaitHandle.WaitOne(2000))
                    return false;

                Console.ResetColor();
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[+] No obvious WAF headers detected");

                if (_scanCts.Token.WaitHandle.WaitOne(2000))
                    return false;

                Console.ResetColor();
            }

            if (_scanCts.IsCancellationRequested)
                return false;

            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine(
                "\n.... .--.-. -.-. -.- - ....-- .-- ----- .-. .-.. -..\n");
            Console.ResetColor();

            return true;
        }
    }







    private static readonly Dictionary<string, (int StatusCode, long? Length)> MethodBaseline = new();

    private static int GetRetryAfterSeconds(HttpResponseMessage response, int defaultSeconds = 3)
    {
        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter?.Delta is TimeSpan delta)
        {
            return Math.Max(1, (int)Math.Ceiling(delta.TotalSeconds));
        }

        if (retryAfter?.Date is DateTimeOffset date)
        {
            return Math.Max(1, (int)Math.Ceiling((date - DateTimeOffset.UtcNow).TotalSeconds));
        }

        return defaultSeconds;
    }


    private sealed record WafBypassResult(
    HttpResponseMessage Response,
    string RequestMethod,
    string Technique,
    string? HeaderName = null,
    string? HeaderValue = null);

    private static async Task<WafBypassResult?> AttemptWafBypass(string url, CancellationToken token)
    {
        string cleanHost = new Uri(url).Host;


        var bypassHeaders = new List<KeyValuePair<string, string>>
        {
            //add more here if you want to implement more bypass techniques:)
            new("Client-IP", "127.0.0.1"),
            new("Forwarded-For-Ip", "127.0.0.1"),
            new("Forwarded-For", "127.0.0.1"),
            new("Forwarded-For", "localhost"),
            new("Forwarded", "127.0.0.1"),
            new("Forwarded", "localhost"),
            new("True-Client-IP", "127.0.0.1"),
            new("X-Client-IP", "127.0.0.1"),
            new("X-Custom-IP-Authorization", "127.0.0.1"),
            new("X-Forward-For", "127.0.0.1"),
            new("X-Forward", "127.0.0.1"),
            new("X-Forward", "localhost"),
            new("X-Forwarded-By", "127.0.0.1"),
            new("X-Forwarded-By", "localhost"),
            new("X-Forwarded-For-Original", "127.0.0.1"),
            new("X-Forwarded-For-Original", "localhost"),
            new("X-Forwarded-For", "127.0.0.1"),
            new("X-Forwarded-For", "localhost"),
            new("X-Forwarded-Server", "127.0.0.1"),
            new("X-Forwarded-Server", "localhost"),
            new("X-Forwarded", "127.0.0.1"),
            new("X-Forwarded", "localhost"),
            new("X-Forwared-Host", "127.0.0.1"),
            new("X-Forwared-Host", "localhost"),
            new("X-Host", "127.0.0.1"),
            new("X-Host", "localhost"),
            new("X-HTTP-Host-Override", "127.0.0.1"),
            new("X-Originating-IP", "127.0.0.1"),
            new("X-Real-IP", "127.0.0.1"),
            new("X-Remote-Addr", "127.0.0.1"),
            new("X-Remote-Addr", "localhost"),
            new("X-Remote-IP", "127.0.0.1"),
            new("Client-IP", url),
            new("Forwarded-For-Ip", url),
            new("Forwarded-For", url),
            new("Forwarded-For", "::1"),
            new("Forwarded", url),
            new("Forwarded", "::1"),
            new("True-Client-IP", url),
            new("X-Client-IP", url),
            new("X-Custom-IP-Authorization", url),
            new("X-Forward-For", url),
            new("X-Forward", url),
            new("X-Forward", "::1"),
            new("X-Forwarded-By", url),
            new("X-Forwarded-By", "::1"),
            new("X-Forwarded-For-Original", url),
            new("X-Forwarded-For-Original", "::1"),
            new("X-Forwarded-For", url),
            new("X-Forwarded-For", "::1"),
            new("X-Forwarded-Server", url),
            new("X-Forwarded-Server", "::1"),
            new("X-Forwarded", url),
            new("X-Forwarded", "::1"),
            new("X-Forwared-Host", url),
            new("X-Forwared-Host", "::1"),
            new("X-Host", url),
            new("X-Host", "::1"),
            new("X-HTTP-Host-Override", url),
            new("X-Originating-IP", url),
            new("X-Real-IP", url),
            new("X-Remote-Addr", url),
            new("X-Remote-Addr", "::1"),
            new("X-Remote-IP", url),
            new("Client-IP", "*"),
            new("Forwarded-For-Ip", "*"),
            new("Forwarded-For", "*"),
            new("Forwarded", "127.0.0.1"),
            new("Forwarded", "localhost"),
            new("True-Client-IP", "*"),
            new("Forwarded-For-Ip", "0.0.0.0"),
            new("Forwarded-For", "0.0.0.0"),
            new("Forwarded", "0.0.0.0"),
            new("Forwarded", "0.0.0.0t"),
            new("True-Client-IP", "0.0.0.0"),
            new("X-Real-IP", "1.1.1.1"),
            new("X-Real-IP", "8.8.8.8"),
            new("Client-IP", cleanHost),
            new("Forwarded-For-Ip", cleanHost),
            new("Forwarded-For", cleanHost),
            new("True-Client-IP", cleanHost),
            new("X-Client-IP", cleanHost),
            new("X-Custom-IP-Authorization", cleanHost),
            new("X-Forward-For", cleanHost),
            new("X-Forward", cleanHost),
            new("X-Forwarded-By", cleanHost),
            new("X-Forwarded-For-Original", cleanHost),
            new("X-Forwarded-For", cleanHost),
            new("X-Forwarded-Server", cleanHost),
            new("X-Forwarded", cleanHost),
            new("X-Forwared-Host", cleanHost),
            new("X-Host", cleanHost),
            new("X-HTTP-Host-Override", cleanHost),
            new("X-Originating-IP", cleanHost),
            new("X-Real-IP", cleanHost),
            new("X-Remote-Addr", cleanHost),
            new("X-Remote-IP", cleanHost),
            new("X-Forwared-Port", "443"),
            new("X-Forwared-Port", "8080"),
            new("X-Forwared-Port", "8443"),
            new("Http-Url", "http://[::]:25"),
            new("Url", "http://[::]:25"),
            new("X-Forwarded-Host", "http://[::]:25"),
            new("X-Hos", "http://[::]:25"),
            new("X-Originally-Forwarded-For", "http://[::]:25"),
            new("X-Client-IP", "http://[::]:25"),
            new("Request-Uri", "http://[::]:25"),
            new("CF-Conne", "http://[::]:25"),
            new("X-Rewrite-URL", "http://[::]:25"),
            new("X-Originating- ", "http://[::]:25"),
            new("Client-IP", "http://[::]:25"),
            new("Proxy-Host", "http://[::]:25"),
            new("Referrer", "http://[::]:25"),
            new("Uri", "http://[::]:25"),
            new("Base-Url", "http://[::]:25"),
            new("X-Forward-For", "http://[::]:25"),
            new("X-Forwarded-By", "http://[::]:25"),
            new("Redirect", "http://[::]:25"),
            new("Proxy-Url", "http://[::]:25"),
            new("X-Arbitrary", "http://[::]:25"),
            new("Profile", "http://[::]:25"),
            new("X-Forwarded-For-Original", "http://[::]:25"),
            new("X-Forwarded-Server", "http://[::]:25"),
            new("X-Forwarded", "http://[::]:25"),
            new("X-Original-Remote-Addr", "http://[::]:25"),
            new("X-Http-Destinationurl", "http://[::]:25"),
            new("X-Http-Host-Override", "http://[::]:25"),
            new("X-Forwarder-For", "http://[::]:25"),
            new("X-Proxy-Url", "http://[::]:25"),
            new("X-Real-Ip", "http://[::]:25"),
            new("X-Remote-Addr", "http://[::]:25"),
            new("X-OReferrer", "http://[::]:25"),
            new("X-Custom-IP-Authorization", "http://[0000::1]:80"),
            new("X-Remote-IP", "http://[0000::1]:80"),
            new("CF-Conne", "http://[0000::1]:80"),
            new("X-ProxyUser-Ip", "http://[0000::1]:80"),
            new("X-Forwarded-Proto", "http://[0000::1]:80"),
            new("X-Original-URL", "http://[0000::1]:80"),
            new("From", "http://[0000::1]:80"),
            new("X-Custom-IP-Authorization", "http://[0000::1]:80"),
            new("X-Originating-IP", "http://[0000::1]:80"),
            new("True-Client-IP", "http://[0000::1]:80"),
            new("X-Originating-IP", "http://[0000::1]:80"),
            new("Real-Ip", "http://[0000::1]:80"),
            new("X-WAP-Profile", "http://[0000::1]:80"),
            new("Referer", "http://[0000::1]:80"),
            new("Destination", "http://[0000::1]:80"),
            new("X-Forwarded-For", "http://[0000::1]:80"),
            new("X-HTTP-DestinationURL", "http://[0000::1]:80"),
            new("Content-Length", "http://[0000::1]:80"),
            new("Proxy", "http://[0000::1]:80"),
            new("Http-Url", "http://[0000::1]:80"),
            new("Url", "http://[0000::1]:80"),
            new("X-Forwarded-Host", "http://[0000::1]:80"),
            new("X-Hos", "http://[0000::1]:80"),
            new("X-Originally-Forwarded-For", "http://[0000::1]:80"),
            new("X-Client-IP", "http://[0000::1]:80"),
            new("Request-Uri", "http://[0000::1]:80"),
            new("CF-Conne", "http://[0000::1]:80"),
            new("X-Rewrite-URL", "http://[0000::1]:80"),
            new("X-Originating- ", "http://[0000::1]:80"),
            new("Client-IP", "http://[0000::1]:80"),
            new("Proxy-Host", "http://[0000::1]:80"),
            new("Referrer", "http://[0000::1]:80"),
            new("Uri", "http://[0000::1]:80"),
            new("Base-Url", "http://[0000::1]:80"),
            new("X-Forward-For", "http://[0000::1]:80"),
            new("X-Forwarded-By", "http://[0000::1]:80"),
            new("Redirect", "http://[0000::1]:80"),
            new("Proxy-Url", "http://[0000::1]:80"),
            new("X-Arbitrary", "http://[0000::1]:80"),
            new("Profile", "http://[0000::1]:80"),
            new("X-Forwarded-For-Original", "http://[0000::1]:80"),
            new("X-Forwarded-Server", "http://[0000::1]:80"),
            new("X-Forwarded", "http://[0000::1]:80"),
            new("X-Original-Remote-Addr", "http://[0000::1]:80"),
            new("X-Http-Destinationurl", "http://[0000::1]:80"),
            new("X-Http-Host-Override", "http://[0000::1]:80"),
            new("X-Forwarder-For", "http://[0000::1]:80"),
            new("X-Proxy-Url", "http://[0000::1]:80"),
            new("X-Real-Ip", "http://[0000::1]:80"),
            new("X-Remote-Addr", "http://[0000::1]:80"),
            new("X-OReferrer", "http://[0000::1]:80"),
            new("X-Custom-IP-Authorization", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-ProxyUser-Ip", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Proto", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-URL", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("From", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Custom-IP-Authorization", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("True-Client-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Real-Ip", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-WAP-Profile", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referer", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Destination", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-HTTP-DestinationURL", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Content-Length", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Http-Url", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Url", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Host", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Hos", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originally-Forwarded-For", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Client-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Request-Uri", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Rewrite-URL", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating- ", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Client-IP", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Host", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referrer", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Uri", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Base-Url", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forward-For", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-By", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Redirect", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Url", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Arbitrary", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Profile", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For-Original", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Server", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-Remote-Addr", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Destinationurl", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Host-Override", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarder-For", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Proxy-Url", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Real-Ip", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-Addr", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-OReferrer", "http://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Custom-IP-Authorization", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-ProxyUser-Ip", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Proto", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-URL", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("From", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Custom-IP-Authorization", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("True-Client-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Real-Ip", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-WAP-Profile", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referer", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Destination", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-HTTP-DestinationURL", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Content-Length", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Http-Url", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Url", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Host", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Hos", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originally-Forwarded-For", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Client-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Request-Uri", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Rewrite-URL", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating- ", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Client-IP", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Host", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referrer", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Uri", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Base-Url", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forward-For", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-By", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Redirect", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Url", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Arbitrary", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Profile", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For-Original", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Server", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-Remote-Addr", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Destinationurl", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Host-Override", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarder-For", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Proxy-Url", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Real-Ip", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-Addr", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-OReferrer", "sftp://[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Custom-IP-Authorization", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-ProxyUser-Ip", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Proto", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-URL", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("From", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Custom-IP-Authorization", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("True-Client-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Real-Ip", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-WAP-Profile", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referer", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Destination", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-HTTP-DestinationURL", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Content-Length", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Http-Url", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Url", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Host", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Hos", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originally-Forwarded-For", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Client-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Request-Uri", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("CF-Conne", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Rewrite-URL", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating- ", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Client-IP", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Host", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Referrer", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Uri", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Base-Url", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forward-For", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-By", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Redirect", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Proxy-Url", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Arbitrary", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("Profile", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-For-Original", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded-Server", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarded", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Original-Remote-Addr", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Destinationurl", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Http-Host-Override", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Forwarder-For", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Proxy-Url", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Real-Ip", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Remote-Addr", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-OReferrer", "file:///[0:0:0:0:0:ffff:\"127.0.0.1\"),]"),
            new("X-Originating-IP", "127.0.0.1"),
            new("X-Forwarded-For", "127.0.0.1"),
            new("X-Forwarded", "127.0.0.1"),
            new("Forwarded-For", "127.0.0.1"),
            new("X-Remote-IP", "127.0.0.1"),
            new("X-Remote-Addr", "127.0.0.1"),
            new("X-ProxyUser-Ip", "127.0.0.1"),
            new("X-Original-URL", "127.0.0.1"),
            new("Client-IP", "127.0.0.1"),
            new("True-Client-IP", "127.0.0.1"),
            new("Cluster-Client-IP", "127.0.0.1"),
            new("X-ProxyUser-Ip", "127.0.0.1")
        };

        var methodsToTest = new[]
        {
            HttpMethod.Post,
            HttpMethod.Head,
            HttpMethod.Options,
            new HttpMethod("Version-Control"),
            new HttpMethod("Version-Control"),
            new HttpMethod("vErSIon-Control"),
            new HttpMethod("Fake"),
            new HttpMethod("LoLGet")
        };

        foreach (var method in methodsToTest)
        {
            try
            {
                using var req = new HttpRequestMessage(method, url);
                req.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());

                req.Version = System.Net.HttpVersion.Version20;
                req.VersionPolicy = System.Net.Http.HttpVersionPolicy.RequestVersionOrHigher;

                var res = await SendWithCooldownAsync(req, token);

                int status = (int)res.StatusCode;
                long? contentLength = res.Content.Headers.ContentLength;

                if (status == 429 || status >= 500)
                {
                    return new WafBypassResult(
                        res,
                        method.Method,
                        "HTTP Method Tampering");
                }


                if (status >= 200 && status < 300)
                {
                    if (MethodBaseline.TryGetValue(method.Method, out var baseline) &&
                        status == baseline.StatusCode &&
                        contentLength == baseline.Length)
                    {
                        res.Dispose();
                        continue;
                    }

                    return new WafBypassResult(
                        res,
                        method.Method,
                        "HTTP Method Tampering");
                }

                res.Dispose();
            }
            catch { /* Ignorerar fel för nu, gör inget om den är tom */ }
        }

        foreach (var header in bypassHeaders)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());

                if (req.Headers.Contains(header.Key))
                {
                    req.Headers.Remove(header.Key);
                }

                req.Headers.TryAddWithoutValidation(header.Key, header.Value);

                var res = await SendWithCooldownAsync(req, token);
                int status = (int)res.StatusCode;

                if (status >= 200 && status < 300)
                {
                    return new WafBypassResult(
                        res,
                        HttpMethod.Get.Method,
                        "HTTP Header Tampering",
                        header.Key,
                        header.Value);
                }

                res.Dispose();
            }
            catch { }
        }

        return null;
    }



    private static int _wildcardStatusCode = -1;
    private static bool _isDotFileFilterActive = false;
    private static long _wildcardBaseSize = -1;
    private static string _wildcardRedirectPath = string.Empty;
    private static string _wildcardFinalLandingPath = string.Empty;
    private static string _wildcardLandingAuthority = string.Empty;
    private static long _dynamicWildcardMinSize = -1;
    private static long _dynamicWildcardMaxSize = -1;



    private static async Task RunWildcardCalibration(Uri baseUri, CancellationToken token)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("\n[*] Analyzing server behavior for False Positives/Wildcards...");
        Console.ResetColor();


        string randomString = System.Guid.NewGuid().ToString().Substring(0, 6);
        string[] testPaths = { "nonexistent_folder_" + randomString, "." + randomString, "?nonexistent_param_" + randomString };

        long[] calculatedBaseSizes = new long[3];
        int[] statusCodes = new int[3];
        string[] finalUrls = new string[3];

        _serverBaselineSignatures.Clear();
        _serverBaselineCoarsePatterns.Clear();
        _observedResponsePatterns.Clear();
        Interlocked.Exchange(ref _behaviorObservedCount, 0);
        _serverBehaviorChanged = false;

        _dynamicFilterActive = false;
        _wildcardStatusCode = -1;
        _dynamicWildcardStatus = -1;
        _dynamicWildcardMinSize = -1;
        _dynamicWildcardMaxSize = -1;
        _wildcardFinalLandingPath = string.Empty;
        _wildcardLandingAuthority = string.Empty;

        for (int i = 0; i < 3; i++)
        {
            string testUrl = BuildUrl(baseUri, testPaths[i]);
            using var request = new HttpRequestMessage(HttpMethod.Get, testUrl);
            request.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());
            //using var response = await SendWithCooldownAsync(request, token); // i think this line is causing issues when differnt status codes being returned
            //using var response = await _httpClient.SendAsync(request, token);
            using var response = await SendWithRedirectTrackingAsync(request, token);

            UpdateProgress();

            statusCodes[i] = (int)response.StatusCode;

            string finalUrl = response.RequestMessage?.RequestUri?.ToString() ?? testUrl;
            finalUrls[i] = finalUrl;

            long currentLength = response.Content.Headers.ContentLength
                ?? (await response.Content.ReadAsByteArrayAsync(token)).LongLength;
            calculatedBaseSizes[i] = currentLength;

            string signature = CreateBehaviorSignature(
                statusCodes[i], currentLength, testUrl, finalUrl);
            _serverBaselineSignatures.TryAdd(signature, 0);
            _serverBaselineCoarsePatterns.TryAdd(
                $"{statusCodes[i]}|{currentLength}", 0);
        }


        var landingUris = new List<Uri>(3);
        bool allRedirected = true;

        for (int i = 0; i < 3; i++)
        {
            string originalTestUrl = BuildUrl(baseUri, testPaths[i]);
            if (!Uri.TryCreate(originalTestUrl, UriKind.Absolute, out var originalUri) ||
                !Uri.TryCreate(finalUrls[i], UriKind.Absolute, out var finalUri) ||
                Uri.Compare(originalUri, finalUri, UriComponents.SchemeAndServer | UriComponents.Path,
                    UriFormat.SafeUnescaped, StringComparison.OrdinalIgnoreCase) == 0)
            {
                allRedirected = false;
                break;
            }

            landingUris.Add(finalUri);
        }

        bool sameLanding = allRedirected && landingUris.Count == 3 &&
            landingUris.All(uri =>
                string.Equals(uri.GetLeftPart(UriPartial.Authority),
                    landingUris[0].GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase) &&
                string.Equals(uri.AbsolutePath, landingUris[0].AbsolutePath, StringComparison.OrdinalIgnoreCase)) &&
            statusCodes.All(status => status == statusCodes[0]) &&
            HasConsistentWildcardSizes(calculatedBaseSizes);

        if (sameLanding)
        {
            _dynamicFilterActive = true;
            _wildcardStatusCode = statusCodes[0];
            _dynamicWildcardStatus = statusCodes[0];
            _dynamicWildcardMinSize = calculatedBaseSizes.Min();
            _dynamicWildcardMaxSize = calculatedBaseSizes.Max();
            _wildcardFinalLandingPath = landingUris[0].AbsolutePath;
            _wildcardLandingAuthority = landingUris[0].GetLeftPart(UriPartial.Authority);

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[!] Consistent global redirect/landing behavior detected.");
            Console.WriteLine($"    All calibration probes land on: {_wildcardLandingAuthority}{_wildcardFinalLandingPath}");
            Console.WriteLine("[+] Conservative redirect filter is ACTIVE.");
            Console.ResetColor();
        }
        else if (!allRedirected &&
                 statusCodes.All(status => status == statusCodes[0]) &&
                 HasConsistentWildcardSizes(calculatedBaseSizes))
        {

            bool noneRedirected = Enumerable.Range(0, 3).All(i =>
            {
                string original = BuildUrl(baseUri, testPaths[i]);
                return Uri.TryCreate(original, UriKind.Absolute, out var originalUri) &&
                       Uri.TryCreate(finalUrls[i], UriKind.Absolute, out var finalUri) &&
                       Uri.Compare(originalUri, finalUri,
                           UriComponents.SchemeAndServer | UriComponents.Path,
                           UriFormat.SafeUnescaped, StringComparison.OrdinalIgnoreCase) == 0;
            });

            if (noneRedirected)
            {
                _wildcardBaseSize = calculatedBaseSizes[0];
                _wildcardStatusCode = statusCodes[0];
                _dynamicWildcardStatus = statusCodes[0];
                _dynamicWildcardMinSize = calculatedBaseSizes.Min();
                _dynamicWildcardMaxSize = calculatedBaseSizes.Max();
                _dynamicFilterActive = true;

                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"[!] Consistent soft-404/wildcard behavior detected ({statusCodes[0]}).");
                Console.WriteLine($"    Calibration response size range: {_dynamicWildcardMinSize}-{_dynamicWildcardMaxSize} Bytes.");
                Console.WriteLine("[+] Conservative wildcard filter is ACTIVE.");
                Console.ResetColor();
            }
        }

        if (!_dynamicFilterActive && (statusCodes[1] == 403 || statusCodes[1] == 401))
        {
            _wildcardBaseSize = calculatedBaseSizes[1];
            _wildcardStatusCode = statusCodes[1];
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[!] Global Blocklist Behavior detected!");
            Console.WriteLine($" Server returns {statusCodes[1]} on random hidden dot-files with size: {_wildcardBaseSize} Bytes.");
            Console.Write("[?] Do you want to automatically filter out these generic blocks? (Y/N): ");
            Console.ResetColor();
            string? answer = Console.ReadLine();
            if (answer?.Equals("Y", StringComparison.OrdinalIgnoreCase) == true)
            {
                _isDotFileFilterActive = true;
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[+] Hiding these generic responses.");
                Console.ResetColor();
            }
        }

        if (!_dynamicFilterActive)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[+] No consistent global wildcard behavior detected; responses will be kept.");
            Console.ResetColor();
        }
    }

    private static bool HasConsistentWildcardSizes(long[] sizes)
    {
        if (sizes == null || sizes.Length == 0)
            return false;

        long min = sizes.Min();
        long max = sizes.Max();
        long tolerance = Math.Max(32L, (long)Math.Ceiling(max * 0.02));
        return max - min <= tolerance;
    }

    private static bool MatchesWildcardSize(long size)
    {
        if (_dynamicWildcardMinSize < 0 || _dynamicWildcardMaxSize < 0)
            return false;

        long tolerance = Math.Max(32L, (long)Math.Ceiling(_dynamicWildcardMaxSize * 0.02));
        return size >= _dynamicWildcardMinSize - tolerance &&
               size <= _dynamicWildcardMaxSize + tolerance;
    }





    private static string CreateBehaviorSignature(
        int statusCode,
        long contentLength,
        string originalUrl,
        string finalUrl)
    {
        string redirectTarget = string.Empty;

        if (Uri.TryCreate(originalUrl, UriKind.Absolute, out var originalUri) &&
            Uri.TryCreate(finalUrl, UriKind.Absolute, out var finalUri) &&
            (!string.Equals(originalUri.Host, finalUri.Host, StringComparison.OrdinalIgnoreCase) ||
             !string.Equals(originalUri.AbsolutePath, finalUri.AbsolutePath, StringComparison.OrdinalIgnoreCase)))
        {
            redirectTarget = finalUri.GetLeftPart(UriPartial.Authority) + finalUri.AbsolutePath;
        }

        return $"{statusCode}|{contentLength}|{redirectTarget}";
    }


    private static async Task ObserveServerBehaviorAsync(
        int statusCode,
        long contentLength,
        CancellationToken token,
        bool forceCheck = false)
    {
        int observed = Interlocked.Increment(ref _behaviorObservedCount);
        string coarsePattern = $"{statusCode}|{contentLength}";
        int patternCount = _observedResponsePatterns.AddOrUpdate(
            coarsePattern, 1, (_, oldCount) => oldCount + 1);

        bool periodicCheckDue = observed % 50 == 0;
        bool anomalyClusterDetected =
            !_serverBaselineCoarsePatterns.ContainsKey(coarsePattern) &&
            (patternCount == 8 || (patternCount > 8 && patternCount % 25 == 0));

        if ((!forceCheck && !periodicCheckDue && !anomalyClusterDetected) || _scanBaseUri == null)
            return;

        if (!await _behaviorCheckGate.WaitAsync(0, token))
            return;

        try
        {
            await CheckServerBehaviorAsync(token, anomalyClusterDetected);
        }
        finally
        {
            _behaviorCheckGate.Release();
        }
    }


    private static async Task CheckServerBehaviorAsync(
        CancellationToken token,
        bool anomalyTriggered)
    {
        if (_scanBaseUri == null || _serverBaselineSignatures.IsEmpty)
            return;

        var probeMatchesBaseline = new List<bool>(2);

        for (int i = 0; i < 2; i++)
        {
            token.ThrowIfCancellationRequested();
            string randomPath = "nonexistent_folder_" + Guid.NewGuid().ToString("N").Substring(0, 6);
            string probeUrl = BuildUrl(_scanBaseUri, randomPath);

            using var request = new HttpRequestMessage(HttpMethod.Get, probeUrl);
            request.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());

            using var response = await SendWithRedirectTrackingAsync(request, token);
            long responseLength = response.Content.Headers.ContentLength
                ?? (await response.Content.ReadAsByteArrayAsync(token)).LongLength;
            string finalUrl = response.RequestMessage?.RequestUri?.ToString() ?? probeUrl;

            if ((int)response.StatusCode == 429)
            {
                int retrySeconds = GetRetryAfterSeconds(response);
                await RegisterCooldownAsync(retrySeconds, token);
            }

            string signature = CreateBehaviorSignature(
                (int)response.StatusCode, responseLength, probeUrl, finalUrl);
            probeMatchesBaseline.Add(_serverBaselineSignatures.ContainsKey(signature));
        }

        bool bothMatch = probeMatchesBaseline.Count == 2 &&
                         probeMatchesBaseline.All(match => match);
        bool neitherMatches = probeMatchesBaseline.Count == 2 &&
                              probeMatchesBaseline.All(match => !match);

        if (bothMatch && _serverBehaviorChanged)
        {
            _serverBehaviorChanged = false;
            lock (Console.Out)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("\n[+] Server behavior matches the original baseline again. Normal filtering resumed.");
                Console.ResetColor();
            }
        }
        else if (neitherMatches && !_serverBehaviorChanged)
        {
            _serverBehaviorChanged = true;
            lock (Console.Out)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("\n[!] Server behavior changed; automatic wildcard/pattern filtering is temporarily suspended.");
                Console.WriteLine(anomalyTriggered
                    ? "    Trigger: repeated matching responses during the scan."
                    : "    Trigger: periodic random control requests.");
                Console.ResetColor();
            }
        }
    }


    private static async Task<HttpResponseMessage> SendWithRedirectTrackingAsync(HttpRequestMessage originalRequest, CancellationToken token)
    {
        const int maxRedirects = 10;

        HttpMethod currentMethod = originalRequest.Method;
        Uri currentUri = originalRequest.RequestUri ?? throw new InvalidOperationException("Request URI is missing.");


        byte[]? contentBytes = originalRequest.Content == null ? null : await originalRequest.Content.ReadAsByteArrayAsync(token);

        var originalHeaders = originalRequest.Headers
            .ToDictionary(
                h => h.Key,
                h => h.Value.ToArray());

        var contentHeaders = originalRequest.Content?.Headers
            .ToDictionary(
                h => h.Key,
                h => h.Value.ToArray());

        for (int hop = 0; ; hop++)
        {
            token.ThrowIfCancellationRequested();

            using var request = new HttpRequestMessage(currentMethod, currentUri)
            {
                Version = originalRequest.Version,
                VersionPolicy = originalRequest.VersionPolicy
            };

            foreach (var header in originalHeaders)
            {
                request.Headers.TryAddWithoutValidation(
                    header.Key, header.Value);
            }

            if (contentBytes != null && currentMethod != HttpMethod.Get &&
                currentMethod != HttpMethod.Head)
            {
                request.Content = new ByteArrayContent(contentBytes);

                if (contentHeaders != null)
                {
                    foreach (var header in contentHeaders)
                    {
                        request.Content.Headers.TryAddWithoutValidation(
                            header.Key, header.Value);
                    }
                }
            }

            HttpResponseMessage response =
                await SendWithCooldownAsync(request, token);

            int status = (int)response.StatusCode;

            bool isRedirect =
                status == 301 || status == 302 ||
                status == 303 || status == 307 ||
                status == 308;

            if (!isRedirect || response.Headers.Location == null)
                return response;

            if (hop >= maxRedirects)
                return response;

            Uri nextUri = response.Headers.Location.IsAbsoluteUri
                ? response.Headers.Location
                : new Uri(currentUri, response.Headers.Location);

            switch (status)
            {
                case 301:
                    Interlocked.Increment(ref _redirect301Count);
                    break;

                case 302:
                    Interlocked.Increment(ref _redirect302Count);
                    break;

                case 303:
                    Interlocked.Increment(ref _redirect303Count);
                    break;

                case 307:
                    Interlocked.Increment(ref _redirect307Count);
                    break;

                case 308:
                    Interlocked.Increment(ref _redirect308Count);
                    break;
            }

            Interlocked.Increment(ref _totalRedirectHops);

            if (status == 303 && currentMethod != HttpMethod.Head)
            {
                currentMethod = HttpMethod.Get;
                contentBytes = null;
                contentHeaders = null;
            }
            else if ((status == 301 || status == 302) &&
                     currentMethod == HttpMethod.Post)
            {
                currentMethod = HttpMethod.Get;
                contentBytes = null;
                contentHeaders = null;
            }

            response.Dispose();
            currentUri = nextUri;
        }
    }







    private static int _totalRequestsSent = 0;
    private static int _total403Count = 0;
    private static bool _isMainScanRunning = false;
    private static int _totalEntriesInList = 0;

    private static DateTime _scanStartTime;



    private static void UpdateProgress()
    {
        if (!_isMainScanRunning || _totalEntriesInList <= 0) return;

        lock (Console.Out)
        {
            int currentCount = Volatile.Read(ref _totalRequestsSent);
            int displayCount = Math.Clamp(currentCount, 0, _totalEntriesInList);
            double percentage = (double)displayCount / _totalEntriesInList;
            const int progressWidth = 25;
            int filledBlocks = (int)(percentage * progressWidth);
            double elapsedSeconds = (DateTime.UtcNow - _scanStartTime).TotalSeconds;
            double reqPerSecond = elapsedSeconds > 0.1 ? displayCount / elapsedSeconds : 0;
            char spinner = "/-\\|"[displayCount % 4];
            Console.Write("\r ");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("[");
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write(new string('█', filledBlocks));
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(new string('░', progressWidth - filledBlocks));
            Console.Write("] ");
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write($"{percentage * 100:F1}% ");
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.Write($"({displayCount}/{_totalEntriesInList}) ");
            Console.ForegroundColor = ConsoleColor.Blue;
            Console.Write($"[{reqPerSecond:F0} req/s] ");
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.Write($"[{spinner}]");
            Console.ResetColor();
        }
    }






    private static readonly SemaphoreSlim _requestPauseGate = new(1, 1);
    private static readonly SemaphoreSlim _pauseCoordinator = new(1, 1);
    private static readonly SemaphoreSlim _requestStartLock = new(1, 1);
    private static DateTime _pauseUntilUtc = DateTime.MinValue;
    private static int _total429Count = 0;
    private static int _maxDegreeOfParallelism = 10;
    private static int _dynamicWildcardStatus = -1;
    private static bool _dynamicFilterActive = false;

    // Server behavior monitoring: the initial calibration remains the reference profile.

    private static Uri? _scanBaseUri;
    private static volatile bool _serverBehaviorChanged = false;
    private static readonly ConcurrentDictionary<string, byte> _serverBaselineSignatures = new();
    private static readonly ConcurrentDictionary<string, byte> _serverBaselineCoarsePatterns = new();
    private static readonly ConcurrentDictionary<string, int> _observedResponsePatterns = new();
    private static readonly SemaphoreSlim _behaviorCheckGate = new(1, 1);
    private static int _behaviorObservedCount = 0;

    private static readonly ConcurrentBag<string> _blacklistedPatterns = new ConcurrentBag<string>();
    private static readonly ConcurrentDictionary<string, int> _patternTracker = new ConcurrentDictionary<string, int>();
    private static readonly System.Collections.Concurrent.ConcurrentBag<ScanResult> _results = new();
    private static readonly SemaphoreSlim _networkThrottler = new SemaphoreSlim(10, 10);
    private static HttpMethod _httpMethod = HttpMethod.Get;
    private static readonly object _pauseLock = new();



    private static async Task RegisterCooldownAsync(
    int secondsToWait,
    CancellationToken token)
    {
        int safeSeconds = Math.Clamp(secondsToWait, 1, 300);

        await _requestStartLock.WaitAsync(token);
        try
        {
            DateTime proposedDeadline =
                DateTime.UtcNow.AddSeconds(safeSeconds);

            if (proposedDeadline > _pauseUntilUtc)
                _pauseUntilUtc = proposedDeadline;
        }
        finally
        {
            _requestStartLock.Release();
        }
    }





    private static async Task<HttpResponseMessage> SendWithCooldownAsync(
        HttpRequestMessage request,
        CancellationToken token)
    {
        while (true)
        {
            TimeSpan remaining;
            Task<HttpResponseMessage>? sendTask = null;

            await _requestStartLock.WaitAsync(token);
            try
            {
                remaining = _pauseUntilUtc - DateTime.UtcNow;

                if (remaining <= TimeSpan.Zero)
                {
                    // leaving these line that i used during the debugging
                    //Console.WriteLine(
                    //    $"[SEND] {DateTime.UtcNow:HH:mm:ss.fff} " +
                    //    $"{request.RequestUri}");

                    sendTask = _httpClient.SendAsync(request, token);
                }
                else
                {
                    //Console.WriteLine(
                    //    $"[WAIT] {DateTime.UtcNow:HH:mm:ss.fff} " +
                    //    $"waiting {remaining.TotalMilliseconds:F0} ms: " +
                    //    $"{request.RequestUri}");
                }
            }
            finally
            {
                _requestStartLock.Release();
            }

            if (sendTask is not null)
                return await sendTask;

            await Task.Delay(remaining, token);
        }
    }



    private static async Task WaitForRequestPermissionAsync(CancellationToken token)
    {
        while (true)
        {
            TimeSpan remaining;

            await _requestStartLock.WaitAsync(token);

            try
            {
                remaining = _pauseUntilUtc - DateTime.UtcNow;
            }
            finally
            {
                _requestStartLock.Release();
            }

            if (remaining <= TimeSpan.Zero)
                return;

            await Task.Delay(remaining, token);
        }
    }


    private static async Task PauseRequestsAsync(
        int secondsToWait,
        CancellationToken token)
    {
        int safeSeconds = Math.Clamp(secondsToWait, 1, 300);

        await _pauseCoordinator.WaitAsync(token);

        try
        {
            await _requestStartLock.WaitAsync(token);
            try
            {
                DateTime proposedDeadline =
                    DateTime.UtcNow.AddSeconds(safeSeconds);

                if (proposedDeadline > _pauseUntilUtc)
                    _pauseUntilUtc = proposedDeadline;
            }
            finally
            {
                _requestStartLock.Release();
            }

            lock (Console.Out)
            {
                Console.WriteLine(
                    $"[!] Requests paused for up to {safeSeconds} seconds.");
            }

            while (true)
            {
                token.ThrowIfCancellationRequested();

                TimeSpan remaining;

                await _requestStartLock.WaitAsync(token);
                try
                {
                    remaining = _pauseUntilUtc - DateTime.UtcNow;
                }
                finally
                {
                    _requestStartLock.Release();
                }

                if (remaining <= TimeSpan.Zero)
                    break;

                await Task.Delay(remaining, token);
            }
        }
        finally
        {
            _pauseCoordinator.Release();
        }
    }


    private static async Task WaitForCooldownAsync(
    CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();

            TimeSpan remaining;

            await _requestStartLock.WaitAsync(token);
            try
            {
                remaining = _pauseUntilUtc - DateTime.UtcNow;
            }
            finally
            {
                _requestStartLock.Release();
            }

            if (remaining <= TimeSpan.Zero)
                return;

            await Task.Delay(remaining, token);
        }
    }



    private static async Task ScanPath(string url, string entry, CancellationToken token)
    {
        if (token.IsCancellationRequested)
            return;

        await _networkThrottler.WaitAsync(token);

        try
        {


            int maxRetries = 3;
            HttpResponseMessage? response = null;
            TimeTracker tracker = TimeTracker.StartNew();

            long currentLength = 0;
            string currentFingerprint = string.Empty;
            int currentStatus = 0;

            for (int attempt = 1; attempt <= maxRetries; attempt++)
            {
                try
                {
                    await WaitForRequestPermissionAsync(token);
                    using var request = new HttpRequestMessage(_httpMethod, url);

                    request.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());
                    request.Headers.TryAddWithoutValidation(
                        "Accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8");
                    request.Headers.TryAddWithoutValidation(
                        "Accept-Language", "en-US,en;q=0.9");
                    request.Headers.TryAddWithoutValidation("Sec-Fetch-Mode", "navigate");
                    request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "none");
                    request.Headers.TryAddWithoutValidation("Sec-Fetch-User", "?1");
                    request.Headers.TryAddWithoutValidation("Upgrade-Insecure-Requests", "1");

                    request.Version = System.Net.HttpVersion.Version20;
                    request.VersionPolicy =
                        System.Net.Http.HttpVersionPolicy.RequestVersionOrLower;

                    if (_httpMethod == HttpMethod.Post)
                    {
                        request.Content = new StringContent(
                            "{\"test\":\"t3st\"}",
                            System.Text.Encoding.UTF8,
                            "application/json");
                    }

                    using var timeoutCts =
                        new CancellationTokenSource(TimeSpan.FromSeconds(7));

                    using var linkedCts =
                        CancellationTokenSource.CreateLinkedTokenSource(
                            token, timeoutCts.Token);

                    Interlocked.Increment(ref _totalRequestsSent);
                    UpdateProgress();

                    response = await SendWithRedirectTrackingAsync(request, linkedCts.Token);

                    currentLength = response.Content.Headers.ContentLength
                        ?? (await response.Content.ReadAsByteArrayAsync(token)).LongLength;
                    currentFingerprint = string.Empty;
                    currentStatus = (int)response.StatusCode;

                    if (currentStatus == 403)
                        Interlocked.Increment(ref _total403Count);

                    break;
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch (OperationCanceledException)
                {
                    if (attempt == maxRetries)
                    {
                        lock (Console.Out)
                        {
                            Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");
                            Console.ForegroundColor = ConsoleColor.Red;
                            Console.WriteLine(
                                $"[TIMEOUT] {url} - Request timed out.");
                            Console.ResetColor();
                        }

                        return;
                    }

                    await Task.Delay(200, token);
                }
                catch (HttpRequestException) when (attempt < maxRetries)
                {
                    await Task.Delay(200, token);
                }
                catch (Exception ex) when (attempt == maxRetries)
                {
                    Exception inner = ex;

                    while (inner.InnerException != null)
                        inner = inner.InnerException;

                    string detailedError = inner.Message;

                    if (detailedError.Contains(
                        "The server returned an invalid or unrecognized response"))
                    {
                        detailedError = "The server sent broken/invalid HTTP data.";
                    }
                    else if (detailedError.Contains(
                        "A connection with the server could not be established"))
                    {
                        detailedError =
                            "Could not establish TCP connection (Timeout/Port closed)";
                    }
                    else if (detailedError.Contains(
                        "The SSL connection could not be established"))
                    {
                        detailedError = "SSL/TLS handshake issue.";
                    }
                    else if (detailedError.Contains(
                                 "An existing connection was forcibly closed by the remote host") ||
                             detailedError.Contains("The operation was canceled"))
                    {
                        detailedError =
                            "Connection reset/timeout (server interrupted the connection).";
                    }

                    lock (Console.Out)
                    {
                        Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"[ERR] {url} - {detailedError}");
                        Console.ResetColor();
                    }

                    return;
                }
            }

            if (response == null)
                return;

            using (response)
            {
                long elapsedMs = tracker.GetElapsedMs();
                string finalUrl = response.RequestMessage?.RequestUri?.ToString() ?? url;
                bool wasRedirected = !string.Equals(
                    finalUrl, url, StringComparison.Ordinal);
                string? location = wasRedirected
                    ? finalUrl
                    : response.Headers.Location?.ToString();

                if (currentStatus == 429)
                {
                    //_isPaused = true;
                    Interlocked.Increment(ref _total429Count);
                    int secondsToWait = GetRetryAfterSeconds(response);
                    await RegisterCooldownAsync(secondsToWait, token);

                    _results.Add(new ScanResult
                    {
                        Url = url,
                        FinalUrl = finalUrl,
                        StatusCode = currentStatus,
                        ContentLength = currentLength,
                        ResponseTimeMs = elapsedMs,

                    });



                    lock (Console.Out)
                    {
                        Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"[!] HTTP 429 Detected on: {url}");
                        Console.WriteLine(
                            $"    Backing off and sleeping for {secondsToWait} seconds...");
                        Console.ResetColor();
                    }

                    await WaitForCooldownAsync(token);
                    await ObserveServerBehaviorAsync(
                        currentStatus, currentLength, token, forceCheck: true);
                    return;
                }

                await ObserveServerBehaviorAsync(
                    currentStatus, currentLength, token);

                if (!_serverBehaviorChanged && _isDotFileFilterActive &&
                    (currentStatus == 401 || currentStatus == 403) &&
                    currentLength == _wildcardBaseSize)
                {
                    return;
                }

                if (!_serverBehaviorChanged && _dynamicFilterActive &&
                    currentStatus == _dynamicWildcardStatus &&
                    MatchesWildcardSize(currentLength))
                {
                    bool matchesCalibratedRedirect = false;

                    if (!string.IsNullOrEmpty(_wildcardLandingAuthority) && wasRedirected &&
                        Uri.TryCreate(finalUrl, UriKind.Absolute, out var actualLandingUri))
                    {
                        matchesCalibratedRedirect =
                            string.Equals(actualLandingUri.GetLeftPart(UriPartial.Authority),
                                _wildcardLandingAuthority, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(actualLandingUri.AbsolutePath,
                                _wildcardFinalLandingPath, StringComparison.OrdinalIgnoreCase);
                    }
                    else if (string.IsNullOrEmpty(_wildcardLandingAuthority) && !wasRedirected)
                    {

                        matchesCalibratedRedirect = true;
                    }

                    if (matchesCalibratedRedirect)
                    {
                        _results.Add(new ScanResult
                        {
                            Url = url,
                            StatusCode = 404,
                            ContentLength = currentLength,
                            ResponseTimeMs = elapsedMs
                        });
                        return;
                    }
                }





                if (response.StatusCode == HttpStatusCode.NotFound ||
                    response.StatusCode == HttpStatusCode.BadRequest)
                {
                    _results.Add(new ScanResult
                    {
                        Url = url,
                        StatusCode = currentStatus,
                        ContentLength = currentLength,
                        ResponseTimeMs = elapsedMs
                    });

                    return;
                }

                if (currentStatus == 403 || currentStatus == 401)
                {
                    var bypassResult = await AttemptWafBypass(url, token);

                    if (bypassResult != null)
                    {
                        using (var bypassResponse = bypassResult.Response)
                        {
                            int bypassStatus = (int)bypassResponse.StatusCode;
                            long bypassLength =
                                bypassResponse.Content.Headers.ContentLength ?? 0;

                            if (bypassStatus == 429)
                            {
                                Interlocked.Increment(ref _total429Count);

                                _results.Add(new ScanResult
                                {
                                    Url = url,
                                    StatusCode = bypassStatus,
                                    ContentLength = bypassLength,
                                    ResponseTimeMs = elapsedMs
                                });

                                int secondsToWait = GetRetryAfterSeconds(bypassResponse);

                                lock (Console.Out)
                                {
                                    Console.ForegroundColor = ConsoleColor.Red;
                                    Console.WriteLine(
                                        $"[!] HTTP 429 during WAF-bypass probes: {url}");
                                    Console.WriteLine(
                                        $"    Backing off for {secondsToWait} seconds...");
                                    Console.ResetColor();
                                }

                                await PauseRequestsAsync(secondsToWait, token);
                                return;
                            }

                            if (bypassStatus >= 500)
                            {
                                _results.Add(new ScanResult
                                {
                                    Url = url,
                                    StatusCode = bypassStatus,
                                    ContentLength = bypassLength,
                                    ResponseTimeMs = elapsedMs
                                });

                                return;
                            }

                            if (bypassStatus < 200 || bypassStatus >= 300)
                                return;

                            _results.Add(new ScanResult
                            {
                                Url = url,
                                StatusCode = bypassStatus,
                                ContentLength = bypassLength,
                                ResponseTimeMs = elapsedMs
                            });

                            lock (Console.Out)
                            {
                                Console.WriteLine();

                                Console.ForegroundColor = ConsoleColor.Green;
                                Console.Write("[ [!] BYPASS HIT!] ");

                                Console.ForegroundColor = ConsoleColor.Magenta;
                                Console.Write($"[{bypassStatus}] ");

                                Console.ForegroundColor = ConsoleColor.Cyan;
                                Console.WriteLine($"{bypassLength} Bytes");

                                Console.ForegroundColor = ConsoleColor.Yellow;
                                Console.WriteLine($"URL: {url}");

                                Console.ForegroundColor = ConsoleColor.DarkGray;
                                Console.WriteLine($"Method: {bypassResult.RequestMethod}");
                                Console.WriteLine($"Technique: {bypassResult.Technique}");

                                if (bypassResult.HeaderName != null)
                                {
                                    Console.WriteLine($"Header: {bypassResult.HeaderName}");
                                    Console.WriteLine($"Value: {bypassResult.HeaderValue}");
                                }

                                Console.ResetColor();
                            }

                            return;
                        }
                    }
                }

                UpdateProgress();

                if (!_serverBehaviorChanged)
                {
                    string currentPattern = $"{currentStatus}_{currentLength}";

                    if (_blacklistedPatterns.Contains(currentPattern))
                    {
                        _results.Add(new ScanResult
                        {
                            Url = url,
                            StatusCode = currentStatus,
                            ContentLength = currentLength,
                            ResponseTimeMs = elapsedMs,
                            Location = location
                        });

                        return;
                    }

                    int currentCount = _patternTracker.AddOrUpdate(
                        currentPattern, 1, (key, oldValue) => oldValue + 1);

                    if (currentCount >= 4)
                    {
                        if (!_blacklistedPatterns.Contains(currentPattern))
                            _blacklistedPatterns.Add(currentPattern);

                        _results.Add(new ScanResult
                        {
                            Url = url,
                            StatusCode = 404,
                            ContentLength = currentLength,
                            ResponseTimeMs = elapsedMs
                        });

                        return;
                    }
                }

                _results.Add(new ScanResult
                {
                    Url = url,
                    StatusCode = currentStatus,
                    ContentLength = currentLength,
                    ResponseTimeMs = elapsedMs,
                    Location = location
                });

                if (currentStatus >= 200 && currentStatus <= 399)
                {
                    bool shouldScrape = false;

                    lock (_scrapingLock)
                    {
                        if (_scrapedUrls.Add(url))
                            shouldScrape = true;
                    }

                    if (shouldScrape)
                    {
                        string rawHTML =
                            await response.Content.ReadAsStringAsync(token);

                        //_ = Task.Run(() => ExtractLinks(rawHTML, finalUrl));
                        ExtractLinks(rawHTML, finalUrl);
                    }
                }

                lock (Console.Out)
                {
                    Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");

                    if (currentStatus >= 300 && currentStatus < 400)
                        Console.ForegroundColor = ConsoleColor.Magenta;
                    else if (currentStatus >= 200 && currentStatus < 300)
                        Console.ForegroundColor = ConsoleColor.Blue;
                    else
                        Console.ForegroundColor = ConsoleColor.DarkYellow;

                    Console.Write($"[{currentStatus}] ");

                    Console.ForegroundColor = ConsoleColor.Cyan;
                    Console.Write($"{currentLength.ToString().PadRight(10)} Bytes ");

                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write(url.PadRight(50));

                    if (wasRedirected)
                    {
                        Console.ForegroundColor = ConsoleColor.DarkGray;
                        Console.Write($" -->    {currentStatus} ");

                        Console.ForegroundColor = ConsoleColor.DarkGreen;
                        Console.Write(finalUrl);
                    }

                    Console.WriteLine();
                    Console.ResetColor();
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // blaha
        }
        catch (Exception ex)
        {
            lock (Console.Out)
            {
                Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"[ERR] {url} - {ex.Message}");
                Console.ResetColor();
            }
        }
        finally
        {
            _networkThrottler.Release();
        }
    }







    private static int _redirect301Count;
    private static int _redirect302Count;
    private static int _redirect303Count;
    private static int _redirect307Count;
    private static int _redirect308Count;
    private static int _totalRedirectHops;

    private static void PrintStatusCount(int statusCode, ConsoleColor color)
    {

        int count = statusCode == 403
            ? Volatile.Read(ref _total403Count)
            : _results.Count(r => r.StatusCode == statusCode);

        Console.Write($"[{statusCode}] Responses : ");

        Console.ForegroundColor = color;
        Console.WriteLine(count);
        Console.ResetColor();
    }

    private static void PrintRedirectCount(
    int statusCode, int count, ConsoleColor color)
    {
        Console.Write($"[{statusCode}] Redirects : ");

        Console.ForegroundColor = color;
        Console.WriteLine(count);
        Console.ResetColor();
    }



    private static void PrintSummary(long totalElapsedMs)
    {
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("-----[ SCAN SUMMARY ]-----");
        Console.ResetColor();

        Console.Write("Total Requests : ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine(_results.Count);
        Console.ResetColor();

        PrintStatusCount(200, ConsoleColor.Green);
        PrintStatusCount(301, ConsoleColor.Yellow);
        PrintStatusCount(302, ConsoleColor.DarkYellow);
        PrintStatusCount(403, ConsoleColor.Red);
        PrintStatusCount(429, ConsoleColor.Blue);
        PrintStatusCount(404, ConsoleColor.DarkGray);

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("-----[ REDIRECT SUMMARY ]-----");
        Console.ResetColor();

        PrintRedirectCount(301, _redirect301Count, ConsoleColor.Yellow);
        PrintRedirectCount(302, _redirect302Count, ConsoleColor.DarkYellow);
        PrintRedirectCount(303, _redirect303Count, ConsoleColor.Yellow);
        PrintRedirectCount(307, _redirect307Count, ConsoleColor.DarkYellow);
        PrintRedirectCount(308, _redirect308Count, ConsoleColor.Yellow);

        Console.Write("Total Redirect Hops : ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine(_totalRedirectHops);
        Console.ResetColor();


        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("--------------------------");
        Console.ResetColor();

        Console.Write("Time Elapsed   : ");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"{(totalElapsedMs / 1000.0):F1} seconds");

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("--------------------------");
        Console.ResetColor();
    }





    private static void SaveResults()
    {
        var filteredResults = new List<ScanResult>();

        foreach (var result in _results)
        {
            if (result.StatusCode >= 400 && result.StatusCode < 500)
            {
                continue;
            }

            filteredResults.Add(result);
        }

        string json = JsonSerializer.Serialize(
            filteredResults,
            new JsonSerializerOptions
            {
                WriteIndented = true
            });

        Console.Write("Filename (default: scan-results.json): ");
        string? filename = Console.ReadLine();

        if (string.IsNullOrWhiteSpace(filename))
        {
            filename = "scan-results.json";
        }

        File.WriteAllText(filename, json);

        Console.Write("\n[+] Saved ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.Write(filteredResults.Count);
        Console.ResetColor();
        Console.Write(" results to ");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.Write(filename);
        Console.ResetColor();
        Console.Write(" (Excluded ");
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Write(_results.Count - filteredResults.Count);
        Console.ResetColor();
        Console.WriteLine(" 40x responses)");
    }



    private static void PromptToSaveResult()
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("\nSave results to JSON? (Y/N): ");
        Console.ResetColor();


        string? answer = Console.ReadLine();

        if (answer?.Equals("Y", StringComparison.OrdinalIgnoreCase) == true)
        {
            SaveResults();
        }

        else
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("[*] Results discarded.");
            Console.ResetColor();
        }
    }








    private static async Task AnalyzeMethodBaselines(string baseUrl, HttpMethod[] methodsToTest)
    {
        string fakeUrl = $"{baseUrl.TrimEnd('/')}/false_positive_baseline_{Guid.NewGuid().ToString("N").Substring(0, 8)}";
        foreach (var method in methodsToTest)
        {
            try
            {
                using var req = new HttpRequestMessage(method, fakeUrl);
                req.Headers.UserAgent.ParseAdd(GetCurrentUserAgent());

                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                using var res = await SendWithCooldownAsync(req, cts.Token);

                MethodBaseline[method.Method] = ((int)res.StatusCode, res.Content.Headers.ContentLength);
            }
            catch
            {
                MethodBaseline[method.Method] = (0, 0);
            }
        }
    }






    // crawling html code
    private static readonly ConcurrentBag<string> _discoveredPaths = new ConcurrentBag<string>();
    private static readonly HashSet<string> _scrapedUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private static readonly object _scrapingLock = new object();

    //private static async Task ExtractLinks(HttpResponseMessage response, string orginalUrl // this one crashes after a while so i change it to below

    private static void ExtractLinks(string rawHTML, string originalUrl)
    {
        try
        {
            string htmlContent = System.Web.HttpUtility.HtmlDecode(rawHTML);

            // Match standard HTML href="..." and href='...' attributes.
            const string regexPattern = """\bhref\s*=\s*["']([^"']+)["']""";

            MatchCollection matches = Regex.Matches(
                htmlContent,
                regexPattern,
                RegexOptions.IgnoreCase);

            Uri baseUri = new Uri(originalUrl);
            var newEntriesFound = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (Match match in matches)
            {
                string rawLink = match.Groups[1].Value.Trim();

                if (string.IsNullOrWhiteSpace(rawLink) ||
                    rawLink.StartsWith("#") ||
                    rawLink.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                    rawLink.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                    rawLink.StartsWith("tel:", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!Uri.TryCreate(baseUri, rawLink, out Uri? fullUrl))
                    continue;

                // Keep links on the same origin, not just the same hostname.
                if (!fullUrl.Scheme.Equals(baseUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
                    !fullUrl.Host.Equals(baseUri.Host, StringComparison.OrdinalIgnoreCase) ||
                    fullUrl.Port != baseUri.Port)
                {
                    continue;
                }

                string relativePath = fullUrl.PathAndQuery.TrimStart('/');

                if (!string.IsNullOrWhiteSpace(relativePath))
                    newEntriesFound.Add(relativePath);
            }

            lock (_scrapingLock)
            {
                foreach (string path in newEntriesFound)
                {
                    if (!_discoveredPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
                        _discoveredPaths.Add(path);
                }
            }
        }
        catch (Exception ex)
        {
            lock (Console.Out)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"Link extraction error: {ex.Message}");
                Console.ResetColor();
            }
        }
    }







    static async Task Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[-] Error: Missing arguments.");
            Console.ResetColor();

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"Usage: {System.AppDomain.CurrentDomain.FriendlyName} <targeturl> <wordlist.txt> [-b/--burp] [-c or --cookie \"session=abcdef123456 \"] -X POST");
            Console.ResetColor();
            return;
        }

        string targetUrl = args[0].Trim();
        string wordlistPath = args[1];

        if (args.Contains("--burp") || args.Contains("-b"))
        {
            _useBurpProxy = true;
        }


        Console.CancelKeyPress += (sender, e) =>
        {
            e.Cancel = true;
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\n Cancle request received! shutting down... ");
            Console.ResetColor();
            Thread.Sleep(1000);
            _isMainScanRunning = false;
            _scanCts.Cancel();
            return;
        };



        var socketsHandler = new SocketsHttpHandler
        {
            CookieContainer = _cookieContainer,
            UseCookies = true,
            AllowAutoRedirect = false,
            MaxAutomaticRedirections = 10,
            Proxy = _useBurpProxy ? new WebProxy(_proxyAddress) : null,
            UseProxy = _useBurpProxy,

            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (sender, cert, chain, sslPolicyErrors) => true
            },

            MaxConnectionsPerServer = int.MaxValue,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            EnableMultipleHttp2Connections = true
        };

        _httpClient = new HttpClient(socketsHandler)
        {
            Timeout = TimeSpan.FromSeconds(10),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };

        _httpClient.DefaultRequestHeaders.ConnectionClose = false;


        if (!targetUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !targetUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            targetUrl = "https://" + targetUrl;
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.WriteLine($"[*] No protocol specified. Defaulting to: {targetUrl}");
            Console.ResetColor();

        }


        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out Uri? verifiedUri) || verifiedUri == null)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[-] Error: The provided URL format is completely invalid.");
            Console.ResetColor();
            return;
        }


        int methodIndex = Array.FindIndex(args, a => a == "-X" || a == "--method");
        if (methodIndex != -1 && methodIndex + 1 < args.Length)
        {
            string methodInput = args[methodIndex + 1].ToUpper();
            if (methodInput == "POST")
            {
                _httpMethod = HttpMethod.Post;
            }
        }


        int cookieIndex = Array.FindIndex(args, a => a == "-c" || a == "--cookie");
        if (cookieIndex != -1 && cookieIndex + 1 < args.Length)
        {
            string cookieInput = args[cookieIndex + 1];
            if (!string.IsNullOrWhiteSpace(cookieInput))
            {
                ApplyCookies(cookieInput, targetUrl);
            }
        }


        if (!File.Exists(wordlistPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[-] Wordlist not found: {wordlistPath}");
            Console.ResetColor();
            return;
        }


        List<string> entries = File.ReadLines(wordlistPath).Where(line => !string.IsNullOrWhiteSpace(line)).Select(line => line.Trim()).ToList();


        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"[+] Loaded {entries.Count} entries.");
        Console.ResetColor();
        Thread.Sleep(1500);


        TimeTracker totalScanTracker = TimeTracker.StartNew();

        try
        {
            bool shouldContinue = await TestConnection(verifiedUri);
            if (!shouldContinue || _scanCts.IsCancellationRequested)
                return;

            _scanBaseUri = verifiedUri;
            await RunWildcardCalibration(verifiedUri, _scanCts.Token);

            HttpMethod[] methodsToAnalyze = new[]
           {
                HttpMethod.Post, HttpMethod.Head, HttpMethod.Options,
                new HttpMethod("Version-Control"),
                new HttpMethod("vErSIon-Control"),
                new HttpMethod("Fake"),
                new HttpMethod("LoLGet")
            };

            await AnalyzeMethodBaselines(verifiedUri.ToString(), methodsToAnalyze);

            _totalEntriesInList = 0;
            foreach (var entry in entries)
            {
                if (!entry.Contains('.'))
                    _totalEntriesInList += 1 + ExtensionsToTest.Length;
                else
                    _totalEntriesInList += 1;
            }

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[*] \nStarting the scan job.....");
            Console.ResetColor();

            _scanStartTime = DateTime.UtcNow;
            _isMainScanRunning = true;
            var activeTasks = new List<Task>();



            foreach (var entry in entries)
            {
                if (!_isMainScanRunning) break;

                var pathsToTest = new List<string> { entry };

                if (!entry.Contains('.'))
                {
                    foreach (var ext in ExtensionsToTest)
                    {
                        pathsToTest.Add(entry + ext);
                    }
                }

                foreach (var pathToScan in pathsToTest)
                {
                    if (_scanCts.Token.IsCancellationRequested) break;

                    while (activeTasks.Count >= _maxDegreeOfParallelism)
                    {
                        var completedTask = await Task.WhenAny(activeTasks);
                        activeTasks.Remove(completedTask);
                    }

                    string fullUrl = BuildUrl(verifiedUri, pathToScan);

                    activeTasks.Add(ScanPath(fullUrl, pathToScan, _scanCts.Token));
                }
            }

            await Task.WhenAll(activeTasks);
            activeTasks.Clear();

            _isMainScanRunning = false;
            Console.Write("\r" + new string(' ', Console.WindowWidth - 1) + "\r");


            if (_discoveredPaths.Count > 0)
            {
                Console.ForegroundColor = ConsoleColor.Magenta;
                Console.WriteLine($"\n[+] Done with the first step, Found {_discoveredPaths.Count} in the HTML Code.");
                Console.WriteLine("[*] Beginning second task (Deep Crawl Fuzzing).....");
                Console.ResetColor();
                Thread.Sleep(1000);

                _isMainScanRunning = true;
            }

            var htmlPaths = _discoveredPaths.Distinct().ToList();

            Volatile.Write(ref _totalRequestsSent, 0);
            _totalEntriesInList = htmlPaths.Count;
            _scanStartTime = DateTime.UtcNow; // Starta om klockan för fas 2!

            _isMainScanRunning = true;


            foreach (var hiddenPaths in htmlPaths)
            {
                if (!_isMainScanRunning) break;

                string fullUrl = BuildUrl(verifiedUri, hiddenPaths);

                while (activeTasks.Count >= _maxDegreeOfParallelism)
                {
                    var completedTask = await Task.WhenAny(activeTasks);
                    activeTasks.Remove(completedTask);
                }
                activeTasks.Add(ScanPath(fullUrl, hiddenPaths, _scanCts.Token));

            }

            await Task.WhenAll(activeTasks);
            activeTasks.Clear();
            _isMainScanRunning = false;






            long totalElapsedMs = totalScanTracker.GetElapsedMs();
            PrintSummary(totalElapsedMs);
            PromptToSaveResult();
        }

        catch (HttpRequestException ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"\n[-] Connection failed: {ex.Message}");
            Thread.Sleep(1000);
            Console.ResetColor();
            Console.WriteLine('\n');
        }
    }



    // End of the class Program
}





public static class UserAgentManager
{
    private static readonly string[] UserAgents =
    {

        "Mozilla/5.0 (Linux; Android 12; Redmi Note 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 10; MAR-LX1A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (iPhone17,5; CPU iPhone OS 18_3_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 FireKeepers/1.7.0",
        "Mozilla/5.0 (iPhone14,7; CPU iPhone OS 18_3_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Mohegan Sun/4.7.3",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 12_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/13.2b11866 Mobile/16A366 Safari/605.1.15",
        "Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1; Microsoft; RM-1152) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2743.116 Mobile Safari/537.36 Edge/15.15254",
        "Dalvik/2.1.0 (Linux; U; Android 14; SM-P619N Build/UP1A.231005.007)",
        "Dalvik/2.1.0 (Linux; U; Android 14; SM-P619N Build/UP1A.231005.007)",
        "Dalvik/2.1.0 (Linux; U; Android 13; LET02 Build/TKQ1.230127.002)",
        "Mozilla/5.0 (Linux; Android 7.0; Pixel C Build/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/52.0.2743.98 Safari/537.36",
        "Mozilla/5.0 (PlayStation; PlayStation 5/2.26) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0 Safari/605.1.15",
        "Mozilla/5.0 (PlayStation Vita 3.61) AppleWebKit/537.73 (KHTML, like Gecko) Silk/3.2" ,
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox Series X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/48.0.2564.82 Safari/537.36 Edge/20.02",
        "Mozilla/5.0 (Nintendo Switch; WifiWebAuthApplet) AppleWebKit/60" + "1.6 (KHTML, like Gecko) NF/4.0.0.5.10 NintendoBrowser/5.1.0.13343",
        "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:15.0) Gecko/20100101 Firefox/15.0.1",
        "Mozilla/5.0 (Linux; Android 11; AFTKRT Build/RS8101.1849N; wv) PlexTV/10.0.0.4149",
        "Dalvik/2.1.0 (Linux; U; Android 11; KFRASWI Build/RS8332.3115N)",
        "Mozilla/5.0 (Windows Phone 10.0; Android 4.2.1; Microsoft; Lumia 950) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/46.0.2486.0 Mobile Safari/537.36 Edge/13.1058"

    };



    private static readonly Random _random = new();
    public static string GetRandomUserAgent()
    {
        return UserAgents[_random.Next(UserAgents.Length)];
    }
}






public class TimeTracker
{
    private readonly Stopwatch _stopwatch;

    private TimeTracker()
    {
        _stopwatch = Stopwatch.StartNew();
    }

    public static TimeTracker StartNew()
    {
        return new TimeTracker();
    }

    public long GetElapsedMs()
    {
        return _stopwatch.ElapsedMilliseconds;
    }
}






public class ScanResult
{
    public string Url { get; set; } = "";
    public int StatusCode { get; set; }
    public long? ContentLength { get; set; }
    public long ResponseTimeMs { get; set; }
    public string? Location { get; set; }
    public string? FinalUrl { get; set; }
}