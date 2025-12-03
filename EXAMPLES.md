# APIScan Usage Examples

## Quick Start Examples

### 1. Basic Discovery Scan
```bash
python apiscan.py -t https://api.example.com -s discovery
```
**Use Case**: Initial reconnaissance to find API documentation and common endpoints.

### 2. Full Security Assessment
```bash
python apiscan.py -t https://api.example.com -s full -o report.json
```
**Use Case**: Comprehensive security audit with results saved to file.

### 3. Authenticated Scan with Bearer Token
```bash
python apiscan.py \
  -t https://api.example.com \
  --auth-token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U \
  -s security
```
**Use Case**: Testing authenticated endpoints with JWT token.

### 4. Stealth Scan (Slow and Careful)
```bash
python apiscan.py \
  -t https://api.example.com \
  --threads 3 \
  --delay 2 \
  --timeout 15
```
**Use Case**: Avoiding IDS/IPS detection during authorized testing.

### 5. Fast Enumeration with Threading
```bash
python apiscan.py \
  -t https://api.example.com \
  -s enum \
  --threads 20
```
**Use Case**: Quickly enumerate endpoints on internal networks.

### 6. Custom Headers and User Agent
```bash
python apiscan.py \
  -t https://api.example.com \
  -H "X-API-Version: v2" \
  -H "Accept: application/json" \
  --user-agent "SecurityScanner/1.0"
```
**Use Case**: Testing specific API versions or mimicking particular clients.

### 7. Testing with API Key Authentication
```bash
python apiscan.py \
  -t https://api.example.com \
  --api-key YOUR_API_KEY_HERE \
  -s full
```
**Use Case**: Scanning APIs that use API key authentication.

### 8. Internal/Development API Scan (Insecure SSL)
```bash
python apiscan.py \
  -t https://dev-api.internal.com \
  -k \
  --threads 5
```
**Use Case**: Testing development or internal APIs with self-signed certificates.

### 9. Rate-Limited Target
```bash
python apiscan.py \
  -t https://api.example.com \
  --delay 0.5 \
  --threads 5 \
  --timeout 30
```
**Use Case**: Testing APIs with rate limiting without triggering blocks.

### 10. Specific Endpoint Testing
```bash
python apiscan.py \
  -t https://api.example.com/v2 \
  -s security \
  -H "Authorization: Bearer TOKEN"
```
**Use Case**: Focusing on a specific API version or base path.

## Real-World Scenarios

### Scenario 1: Bug Bounty Reconnaissance
```bash
# Step 1: Discovery
python apiscan.py -t https://api.target.com -s discovery -o discovery.json

# Step 2: Enumerate endpoints
python apiscan.py -t https://api.target.com -s enum --threads 10 -o endpoints.json

# Step 3: Security scan with authentication
python apiscan.py -t https://api.target.com -s security --auth-token YOUR_TOKEN -o security.json
```

### Scenario 2: Penetration Testing Engagement
```bash
# Comprehensive scan with all options
python apiscan.py \
  -t https://target-api.client.com \
  -s full \
  --auth-token CLIENT_PROVIDED_TOKEN \
  --threads 10 \
  --delay 0.2 \
  --timeout 15 \
  -o pentest_report.json \
  -H "User-Agent: ClientApprovedScanner/1.0"
```

### Scenario 3: Internal Security Audit
```bash
# Full internal scan with insecure SSL allowed
python apiscan.py \
  -t https://internal-api.company.local \
  -s full \
  -k \
  --threads 15 \
  --timeout 30 \
  -o internal_audit.json
```

### Scenario 4: OSCP Lab Practice
```bash
# Simulate OSCP-style API enumeration
python apiscan.py \
  -t http://10.10.10.100:8080/api \
  -s enum \
  --threads 20 \
  -o lab_results.json

# Follow up with security scan
python apiscan.py \
  -t http://10.10.10.100:8080/api \
  -s security \
  --delay 0.1
```

### Scenario 5: GraphQL API Testing
```bash
# First, run general scan
python apiscan.py -t https://api.example.com/graphql -s discovery

# Then use specialized GraphQL scanner
python graphql_scanner.py https://api.example.com/graphql
```

## Output Analysis

### Understanding Severity Levels

- **CRITICAL**: Immediate security risk requiring urgent attention
  - Example: SQL injection, authentication bypass, remote code execution

- **HIGH**: Serious security vulnerability that should be fixed soon
  - Example: Weak credentials accepted, permissive CORS, mass assignment

- **MEDIUM**: Security issue that could be exploited under certain conditions
  - Example: No rate limiting, missing introspection protection

- **LOW**: Security best practice not followed, lower risk
  - Example: Missing security headers

### Sample Output Interpretation

```
[✓] Found: /swagger.json (Status: 200)
```
**Meaning**: API documentation is publicly accessible - good for reconnaissance.

```
[✗] CRITICAL: Weak credentials work on /api/login
```
**Meaning**: Default/weak credentials (admin:admin) are accepted - immediate fix required.

```
[!] No rate limiting detected (50 requests in 2.45s)
```
**Meaning**: API doesn't limit request rates - vulnerable to brute force and DoS.

```
[!] Missing: Strict-Transport-Security
```
**Meaning**: HSTS header not set - vulnerable to protocol downgrade attacks.

## Advanced Techniques

### Combining with Other Tools

```bash
# Use APIScan for discovery, then test with curl
python apiscan.py -t https://api.example.com -s discovery -o discovery.json
cat discovery.json | jq '.endpoints[].path' | while read endpoint; do
    curl -X POST "https://api.example.com$endpoint" -v
done
```

### Integrating into CI/CD Pipeline

```bash
#!/bin/bash
# security_scan.sh - Run in CI/CD

python apiscan.py \
  -t https://staging-api.example.com \
  -s security \
  --auth-token $CI_API_TOKEN \
  -o scan_results.json

# Check for critical/high vulnerabilities
CRITICAL=$(jq '[.vulnerabilities[] | select(.severity=="CRITICAL")] | length' scan_results.json)
HIGH=$(jq '[.vulnerabilities[] | select(.severity=="HIGH")] | length' scan_results.json)

if [ $CRITICAL -gt 0 ] || [ $HIGH -gt 0 ]; then
    echo "Security scan failed: $CRITICAL critical, $HIGH high vulnerabilities found"
    exit 1
fi
```

### Using as Python Module

```python
#!/usr/bin/env python3
from apiscan import APIScanner

options = {
    'scan_type': 'full',
    'threads': 10,
    'timeout': 10,
    'auth_token': 'YOUR_TOKEN'
}

scanner = APIScanner('https://api.example.com', options)
scanner.run_scan()

# Access results
vulnerabilities = scanner.results['vulnerabilities']
for vuln in vulnerabilities:
    if vuln['severity'] == 'CRITICAL':
        print(f"CRITICAL: {vuln['description']}")
```

## Troubleshooting Examples

### Issue: SSL Certificate Verification Failed
```bash
# Solution: Use -k flag (only for authorized testing!)
python apiscan.py -t https://api.example.com -k
```

### Issue: Connection Timeout
```bash
# Solution: Increase timeout and reduce threads
python apiscan.py -t https://api.example.com --timeout 30 --threads 3
```

### Issue: Rate Limited by Target
```bash
# Solution: Add delay between requests
python apiscan.py -t https://api.example.com --delay 1 --threads 5
```

### Issue: 403 Forbidden on All Endpoints
```bash
# Solution: Add authentication or required headers
python apiscan.py -t https://api.example.com \
  --auth-token YOUR_TOKEN \
  -H "X-Required-Header: value"
```

## Tips for Effective Scanning

1. **Start Small**: Begin with discovery scan before running full scan
2. **Use Authentication**: Always provide valid credentials when testing auth-protected APIs
3. **Respect Rate Limits**: Use --delay flag to avoid overwhelming targets
4. **Save Results**: Always use -o flag to save results for reporting
5. **Iterate**: Run multiple scans with different parameters for thorough testing
6. **Manual Verification**: Always manually verify automated findings
7. **Document Everything**: Keep detailed notes of your testing process

## OSCP-Specific Tips

For OSCP exam and lab preparation:

```bash
# Quick enumeration (time-sensitive exam environment)
python apiscan.py -t http://TARGET:PORT/api -s enum --threads 20 -o enum.json

# Look for low-hanging fruit
python apiscan.py -t http://TARGET:PORT/api -s security | grep -E "CRITICAL|HIGH"

# Test discovered endpoints manually
# Don't rely solely on automated tools!
```

Remember: In OSCP, automated tools are allowed but manual verification is crucial.

## Legal and Ethical Reminders

- ✅ Always get written authorization before scanning
- ✅ Stay within the scope of your engagement
- ✅ Use appropriate rate limiting to avoid DoS
- ✅ Document all findings thoroughly
- ❌ Never scan without permission
- ❌ Don't test production systems without approval
- ❌ Avoid causing service disruption

---

**Happy (Authorized) Hacking!** 🔒
