# Dirspector
Fast and lightweight web directory scanner for  content discovery. Built for security researchers and authorized penetration testing.



### Building from Source

If you prefer not to download a precompiled executable, you can build Dirspector yourself directly from the source code.

**Requirements:**
- .NET SDK (version required by the project).
**Build a self-contained Windows x64 executable:**
Clone the repository:
git clone https://github.com/YOUR-USERNAME/Dirspector.git
cd Dirspector

Publish as a single-file executable:
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true

The resulting executable will be available in:
bin/Release/<target-framework>/win-x64/publish/

This produces a standalone Windows executable that does not require the .NET runtime to be installed separately.
You can also build from source using your preferred .NET-compatible development environment or IDE.





Dirspector requires a target URL and a wordlist.
Dirspector.exe https://example.com wordlist.txt
	. If no protocol is specified, Dirspector automatically defaults to HTTPS.








### Command-Line Options

| Option           |                        Description                         |
|------------------|------------------------------------------------------------|
| '-b', '--burp'   | Route HTTP traffic through Burp Suite at '127.0.0.1:8080'. |
| '-c', '--cookie' | Supply cookies for authenticated scanning.                 |
| '-X', '--method' | Use POST instead of the default GET method.                |

### Examples
**Using Burp Suite**
dotnet run -- https://example.com wordlist.txt -b


Make sure Burp Suite is listening on 127.0.0.1:8080.



**Authenticated scanning with cookies**
dotnet run -- https://example.com wordlist.txt -c "session=abcdef123456"


**Using POST requests**
dotnet run -- https://example.com wordlist.txt -X POST


**Combining options**
dotnet run -- https://example.com wordlist.txt -b -c "session=abcdef123456" -X POST



### How The Scanner Works

**1. Connection & Server Analysis**

- Tests connectivity to the target.
- Displays response headers and response time.
- Checks for common WAF/CDN indicators.
- Performs initial wildcard and server-response calibration.

**2. Directory & File Discovery**

- Tests paths from the supplied wordlist.
- Automatically tests a collection of common file extensions for entries without an extension.
- Tracks HTTP status codes, response sizes and redirects.


**3. WAF Response Analysis**

- Identifies possible WAF/CDN protection.
- Performs additional HTTP method and header tests when encountering 401 or 403 responses.
- Reports potentially successful alternative requests.


**4. Automatic HTML Crawling**

- Extracts links from discovered HTML responses.
- Restricts discovered links to the target's origin.
- Runs a second discovery phase against the collected paths.


**5. Results & Reporting**

- Displays a scan summary with HTTP status codes, redirect statistics and elapsed time.
- Offers to export scan results as formatted JSON.
- Allows a custom output filename.



### Output

By default, the JSON export filename is:
scan-results.json


The export includes URL, HTTP status code, content length, response time and available redirect information.
The current export implementation excludes 4xx responses.



### Stopping a Scan
Press `Ctrl+C` to request cancellation of the current scan.



### Additional Capabilities
Dirspector also includes several built-in features to improve discovery and response analysis:

- **Smart Response Filtering** – Helps reduce false positives caused by wildcard responses and dynamic server content.
- **Redirect Analysis** – Tracks redirect destinations and response behavior.
- **WAF/CDN Detection** – Identifies common indicators of web application firewalls and CDN protection.
- **Alternative Request Testing** – Tests alternative HTTP methods and headers against restricted responses.
- **Authenticated Scanning** – Supports cookie-based scanning for authenticated areas.
- **Burp Suite Integration** – Allows traffic inspection through a local Burp Suite proxy.
- **Automatic Crawling** – Extracts additional same-origin endpoints and scans them in a second phase.

These features work together to provide more context than a traditional wordlist-based directory scanner.


### Performance & Concurrency

Dirspector uses 'SemaphoreSlim' to control request concurrency and network throttling.
This part of the scanner has required lots of planing and debugging to make sure the correct behaviouir is in place rather than just "hammering" the endpoint recless
If you want to increase or decrease the scanning speed, you can adjust the relevant values in the source code:

- **Increase the values** to allow more concurrent requests. This may improve scan speed but also increases the load on the target.
- **Decrease the values** to reduce concurrency and perform a more conservative scan.

For example, changing the default value from 10 to 5 reduces the allowed concurrency, while changing it to `20` increases it.

These settings are currently configured in the source code and are not exposed as command-line options.
