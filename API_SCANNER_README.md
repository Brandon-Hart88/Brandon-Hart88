# APIScan - Advanced API Security Scanner

A comprehensive API security scanner inspired by Nmap, designed for authorized penetration testing and security assessments of REST APIs.

## 🎯 Purpose

APIScan is a professional-grade API security testing tool that helps security professionals identify vulnerabilities and misconfigurations in APIs. It's designed for:

- Authorized penetration testing engagements
- Security audits and assessments
- Bug bounty hunting (with proper authorization)
- Educational purposes and security research
- OSCP/OSEP preparation and practice

## ⚠️ Legal Disclaimer

**FOR AUTHORIZED TESTING ONLY**

This tool is intended for security professionals to test systems they have explicit permission to test. Unauthorized access to computer systems is illegal. Always ensure you have written authorization before scanning any API.

## 🚀 Features

### Discovery & Reconnaissance
- **API Documentation Discovery**: Automatically finds Swagger, OpenAPI, and other API docs
- **Framework Detection**: Identifies underlying technologies and frameworks
- **Version Detection**: Discovers API versions and endpoints
- **Common Endpoint Enumeration**: Tests for standard API paths

### Security Testing (OWASP API Security Top 10)
1. **Broken Object Level Authorization (BOLA/IDOR)**
2. **Broken Authentication**: Tests for weak credentials and auth bypasses
3. **Excessive Data Exposure**: Identifies sensitive data leakage
4. **Lack of Rate Limiting**: Detects missing rate limiting controls
5. **Broken Function Level Authorization**: Tests privilege escalation
6. **Mass Assignment**: Checks for parameter injection vulnerabilities
7. **Security Misconfiguration**: Validates security headers and CORS
8. **Injection Flaws**: Tests for SQL, NoSQL, and command injection
9. **Improper Assets Management**: Discovers undocumented endpoints
10. **Insufficient Logging & Monitoring**: Checks for audit trails

### Additional Features
- Multi-threaded scanning for performance
- Custom authentication (Bearer tokens, API keys, custom headers)
- Multiple output formats (JSON, TXT)
- Configurable rate limiting and delays
- SSL/TLS verification (can be disabled for testing)
- Detailed vulnerability reporting with severity levels

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/Brandon-Hart88/Brandon-Hart88.git
cd Brandon-Hart88

# Install dependencies
pip install -r requirements.txt

# Make the script executable (Linux/Mac)
chmod +x apiscan.py
```

## 🔧 Usage

### Basic Scans

```bash
# Full scan (all tests)
python apiscan.py -t https://api.example.com

# Discovery scan only
python apiscan.py -t https://api.example.com -s discovery

# Security scan only
python apiscan.py -t https://api.example.com -s security

# Endpoint enumeration only
python apiscan.py -t https://api.example.com -s enum
```

### Authentication

```bash
# With Bearer token
python apiscan.py -t https://api.example.com --auth-token YOUR_JWT_TOKEN

# With API key
python apiscan.py -t https://api.example.com --api-key YOUR_API_KEY

# With custom headers
python apiscan.py -t https://api.example.com -H "Authorization: Custom TOKEN" -H "X-Custom-Header: Value"
```

### Advanced Options

```bash
# With custom threading and timeout
python apiscan.py -t https://api.example.com --threads 20 --timeout 15

# With rate limiting (delay between requests)
python apiscan.py -t https://api.example.com --delay 0.5

# Save results to file
python apiscan.py -t https://api.example.com -o report.json -f json

# Allow insecure SSL (for testing environments)
python apiscan.py -t https://api.example.com -k

# Custom User-Agent
python apiscan.py -t https://api.example.com --user-agent "MyCustomScanner/1.0"
```

### Complete Example

```bash
python apiscan.py \
  -t https://api.example.com \
  -s full \
  --auth-token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9... \
  --threads 15 \
  --timeout 10 \
  --delay 0.2 \
  -o security_report.json \
  -f json \
  -H "User-Agent: APIScan/1.0"
```

## 📊 Output Examples

### Terminal Output

```
======================================================================
   ___  ___  ____    ____
  / _ | / _ \/  _/__ / __/______ ____
 / __ |/ ___// /(_-</ /_ / __/ // / _ \
/_/ |_/_/  /___/___/___/ \__/\_,_/_//_/

    Advanced API Security Scanner v1.0
    Inspired by Nmap - For Authorized Testing Only
======================================================================

Target: https://api.example.com
Scan Started: 2025-12-03 14:30:00

[*] Running Discovery Scan...
[+] Checking for API documentation and common endpoints...
[✓] Found: /swagger.json (Status: 200)
[✓] Found: /api/v1/docs (Status: 200)
[✓] Server: nginx/1.21.0

[*] Running Security Scan (OWASP API Top 10)...
[+] Testing Authentication Security...
[✗] CRITICAL: Weak credentials work on /api/login
[!] No rate limiting detected (50 requests in 2.45s)

======================================================================
SCAN RESULTS
======================================================================

Summary:
  Target: https://api.example.com
  Endpoints Found: 23
  Vulnerabilities Found: 8

Vulnerabilities by Severity:
  CRITICAL: 2
  HIGH: 3
  MEDIUM: 2
  LOW: 1

[✓] Report saved to: report.json
```

### JSON Output

```json
{
  "target": "https://api.example.com",
  "scan_time": "2025-12-03T14:30:00",
  "endpoints": [
    {
      "path": "/swagger.json",
      "status": 200,
      "type": "documentation",
      "content_type": "application/json"
    }
  ],
  "vulnerabilities": [
    {
      "severity": "CRITICAL",
      "endpoint": "/api/login",
      "method": "POST",
      "description": "Weak credentials accepted: admin:admin",
      "timestamp": "2025-12-03T14:30:15"
    }
  ],
  "info": {
    "server": "nginx/1.21.0"
  }
}
```

## 🎓 OSCP/OSEP Relevance

This tool is particularly useful for OSCP/OSEP exam preparation:

- **API Enumeration**: Practice discovering hidden endpoints and functionality
- **Authentication Testing**: Learn to identify auth bypasses and weak credentials
- **Injection Testing**: Understand various injection attack vectors
- **Security Misconfiguration**: Identify common misconfigurations
- **Report Writing**: Generate professional security reports

## 🔍 Scan Types Explained

### Discovery Scan (`-s discovery`)
- Finds API documentation (Swagger, OpenAPI)
- Identifies common endpoints (/health, /status, /docs)
- Detects API framework and version
- Maps API structure

### Enumeration Scan (`-s enum`)
- Brute-forces common API endpoints
- Tests multiple HTTP methods (GET, POST, PUT, DELETE, etc.)
- Identifies accessible resources
- Maps allowed HTTP methods per endpoint

### Security Scan (`-s security`)
- Tests authentication mechanisms
- Checks for rate limiting
- Validates security headers (HSTS, CSP, X-Frame-Options)
- Tests CORS configuration
- Checks for injection vulnerabilities
- Tests for mass assignment issues

### Full Scan (`-s full`)
- Runs all scan types in sequence
- Comprehensive security assessment
- Complete attack surface mapping

## 🛡️ OWASP API Security Top 10 Coverage

| OWASP Category | Test Coverage |
|----------------|---------------|
| API1:2023 Broken Object Level Authorization | ✓ IDOR testing |
| API2:2023 Broken Authentication | ✓ Weak credentials, auth bypass |
| API3:2023 Broken Object Property Level Authorization | ✓ Mass assignment testing |
| API4:2023 Unrestricted Resource Consumption | ✓ Rate limiting checks |
| API5:2023 Broken Function Level Authorization | ✓ Privilege escalation tests |
| API6:2023 Unrestricted Access to Sensitive Business Flows | ✓ Business logic testing |
| API7:2023 Server Side Request Forgery | ⚠️ Partial coverage |
| API8:2023 Security Misconfiguration | ✓ Headers, CORS, SSL |
| API9:2023 Improper Inventory Management | ✓ Endpoint discovery |
| API10:2023 Unsafe Consumption of APIs | ⚠️ Partial coverage |

## 🔧 Customization

### Adding Custom Endpoints

Edit the `common_endpoints` list in `endpoint_enumeration()` method:

```python
common_endpoints = [
    '/api/users',
    '/api/custom',
    # Add your endpoints here
]
```

### Adding Custom Injection Payloads

Edit the `injection_payloads` list in `check_injection()` method:

```python
injection_payloads = [
    "' OR '1'='1",
    # Add your payloads here
]
```

## 🚦 Best Practices

1. **Always get authorization** before scanning any API
2. **Start with discovery** to understand the API structure
3. **Use rate limiting** (`--delay`) to avoid overwhelming the target
4. **Authenticate properly** when testing auth-protected endpoints
5. **Review results carefully** - automated tools can have false positives
6. **Combine with manual testing** for thorough assessment
7. **Document your findings** using the output files

## 📈 Performance Tips

- Adjust `--threads` based on target capacity (default: 10)
- Use `--timeout` to handle slow responses (default: 10s)
- Use `--delay` to space out requests and avoid rate limiting
- Use specific scan types (`-s`) instead of full scans when appropriate
- Test against development/staging environments first

## 🐛 Troubleshooting

### SSL Certificate Errors
```bash
# Use -k flag to allow insecure connections
python apiscan.py -t https://api.example.com -k
```

### Connection Timeouts
```bash
# Increase timeout and reduce threads
python apiscan.py -t https://api.example.com --timeout 30 --threads 5
```

### Rate Limiting Issues
```bash
# Add delay between requests
python apiscan.py -t https://api.example.com --delay 1
```

## 🤝 Contributing

Contributions are welcome! Areas for improvement:

- Additional OWASP API Top 10 tests
- GraphQL scanning capabilities
- WebSocket testing
- Better reporting formats (HTML, PDF)
- Custom wordlist support
- Plugin architecture

## 📚 References

- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [HackTricks - API Security](https://book.hacktricks.xyz/network-services-pentesting/pentesting-web/web-api-pentesting)

## 📄 License

This tool is provided for educational and authorized testing purposes only. Use responsibly and ethically.

## 👤 Author

Brandon Hart
- Email: bhart18@wgu.edu
- GitHub: [@Brandon-Hart88](https://github.com/Brandon-Hart88)
- Focus: Penetration Testing & OSCP Preparation

## ⚡ Fun Fact

Just like walrus milk is pink, API security isn't always what it seems on the surface! 🦭

---

**Remember**: With great power comes great responsibility. Always test ethically and legally.
