#!/usr/bin/env python3
"""
APIScan - Advanced API Security Scanner
Inspired by Nmap for API reconnaissance and vulnerability assessment

Author: Brandon Hart
Purpose: Authorized API penetration testing and security assessment
"""

import argparse
import sys
import json
import requests
import time
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import warnings

# Suppress SSL warnings for testing environments
warnings.filterwarnings('ignore', message='Unverified HTTPS request')

class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class APIScanner:
    """Main API Scanner class"""

    def __init__(self, target: str, options: Dict[str, Any]):
        self.target = target.rstrip('/')
        self.options = options
        self.results = {
            'target': target,
            'scan_time': datetime.now().isoformat(),
            'endpoints': [],
            'vulnerabilities': [],
            'info': {},
            'stats': {}
        }
        self.session = requests.Session()
        self.session.verify = not options.get('insecure', False)

        # Set custom headers if provided
        if options.get('headers'):
            self.session.headers.update(options['headers'])

        # Set authentication
        if options.get('auth_token'):
            self.session.headers['Authorization'] = f"Bearer {options['auth_token']}"
        elif options.get('api_key'):
            self.session.headers['X-API-Key'] = options['api_key']

    def print_banner(self):
        """Display tool banner"""
        banner = f"""
{Colors.OKBLUE}{'='*70}
   ___  ___  ____    ____
  / _ | / _ \/  _/__ / __/______ ____
 / __ |/ ___// /(_-</ /_ / __/ // / _ \
/_/ |_/_/  /___/___/___/ \__/\_,_/_//_/

    Advanced API Security Scanner v1.0
    Inspired by Nmap - For Authorized Testing Only
{'='*70}{Colors.ENDC}

{Colors.OKCYAN}Target:{Colors.ENDC} {self.target}
{Colors.OKCYAN}Scan Started:{Colors.ENDC} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
        print(banner)

    def run_scan(self):
        """Execute the complete scan"""
        self.print_banner()

        scan_types = self.options.get('scan_type', 'full')

        if scan_types == 'full' or 'discovery' in scan_types:
            self.discovery_scan()

        if scan_types == 'full' or 'security' in scan_types:
            self.security_scan()

        if scan_types == 'full' or 'enum' in scan_types:
            self.endpoint_enumeration()

        self.generate_report()

    def discovery_scan(self):
        """Discover API type, version, and common endpoints"""
        print(f"\n{Colors.HEADER}[*] Running Discovery Scan...{Colors.ENDC}")

        # Check for common API documentation endpoints
        doc_paths = [
            '/swagger.json', '/swagger.yaml', '/swagger-ui.html',
            '/openapi.json', '/openapi.yaml',
            '/api-docs', '/api/docs', '/api/swagger',
            '/docs', '/redoc', '/api/v1/docs',
            '/graphql', '/graphiql',
            '/.well-known/openid-configuration',
            '/api/v1', '/api/v2', '/api/v3',
            '/v1', '/v2', '/v3',
            '/health', '/status', '/ping',
            '/api/health', '/api/status'
        ]

        print(f"{Colors.OKCYAN}[+] Checking for API documentation and common endpoints...{Colors.ENDC}")

        for path in doc_paths:
            url = urljoin(self.target, path)
            try:
                resp = self.session.get(url, timeout=self.options.get('timeout', 10))
                if resp.status_code == 200:
                    print(f"{Colors.OKGREEN}[✓] Found: {path} (Status: {resp.status_code}){Colors.ENDC}")
                    self.results['endpoints'].append({
                        'path': path,
                        'status': resp.status_code,
                        'type': 'documentation' if 'doc' in path or 'swagger' in path else 'common',
                        'content_type': resp.headers.get('Content-Type', 'unknown')
                    })

                    # Try to parse OpenAPI/Swagger docs
                    if 'swagger' in path or 'openapi' in path:
                        self.parse_openapi(resp)
            except requests.exceptions.RequestException:
                pass

        # Detect API framework and version
        self.detect_framework()

    def detect_framework(self):
        """Detect API framework and technology"""
        print(f"\n{Colors.OKCYAN}[+] Detecting API framework and technology...{Colors.ENDC}")

        try:
            resp = self.session.get(self.target, timeout=self.options.get('timeout', 10))
            headers = resp.headers

            # Check server headers
            if 'Server' in headers:
                print(f"{Colors.OKGREEN}[✓] Server: {headers['Server']}{Colors.ENDC}")
                self.results['info']['server'] = headers['Server']

            # Check for framework-specific headers
            framework_headers = {
                'X-Powered-By': 'Framework',
                'X-AspNet-Version': 'ASP.NET',
                'X-Runtime': 'Runtime',
                'X-Frame-Options': 'Security Header'
            }

            for header, desc in framework_headers.items():
                if header in headers:
                    print(f"{Colors.OKGREEN}[✓] {desc}: {headers[header]}{Colors.ENDC}")
                    self.results['info'][header.lower()] = headers[header]

        except requests.exceptions.RequestException as e:
            print(f"{Colors.WARNING}[!] Could not detect framework: {str(e)}{Colors.ENDC}")

    def parse_openapi(self, response):
        """Parse OpenAPI/Swagger documentation"""
        try:
            spec = response.json()
            if 'paths' in spec:
                print(f"{Colors.OKGREEN}[✓] OpenAPI/Swagger spec found with {len(spec['paths'])} endpoints{Colors.ENDC}")
                self.results['info']['openapi_paths'] = list(spec['paths'].keys())
        except:
            pass

    def endpoint_enumeration(self):
        """Enumerate common API endpoints using wordlists"""
        print(f"\n{Colors.HEADER}[*] Running Endpoint Enumeration...{Colors.ENDC}")

        # Common API endpoints
        common_endpoints = [
            '/api/users', '/api/user', '/api/login', '/api/auth',
            '/api/register', '/api/admin', '/api/config', '/api/settings',
            '/api/token', '/api/refresh', '/api/logout',
            '/api/profile', '/api/account', '/api/password',
            '/api/products', '/api/items', '/api/orders',
            '/api/posts', '/api/comments', '/api/messages',
            '/api/upload', '/api/download', '/api/files',
            '/api/search', '/api/data', '/api/export',
            '/admin', '/dashboard', '/console',
            '/debug', '/test', '/dev'
        ]

        methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']

        print(f"{Colors.OKCYAN}[+] Testing {len(common_endpoints)} common endpoints...{Colors.ENDC}")

        with ThreadPoolExecutor(max_workers=self.options.get('threads', 10)) as executor:
            futures = []
            for endpoint in common_endpoints:
                futures.append(executor.submit(self.test_endpoint, endpoint, methods))

            for future in as_completed(futures):
                future.result()

    def test_endpoint(self, endpoint: str, methods: List[str]):
        """Test an endpoint with various HTTP methods"""
        url = urljoin(self.target, endpoint)

        for method in methods:
            try:
                resp = self.session.request(
                    method,
                    url,
                    timeout=self.options.get('timeout', 10),
                    allow_redirects=False
                )

                # Interesting status codes
                if resp.status_code not in [404, 405]:
                    print(f"{Colors.OKGREEN}[✓] {method} {endpoint} - Status: {resp.status_code}{Colors.ENDC}")

                    endpoint_data = {
                        'path': endpoint,
                        'method': method,
                        'status': resp.status_code,
                        'content_length': len(resp.content),
                        'content_type': resp.headers.get('Content-Type', 'unknown')
                    }

                    self.results['endpoints'].append(endpoint_data)

                    # Check for potential issues
                    if resp.status_code == 500:
                        self.add_vulnerability('ERROR', endpoint, method,
                                             'Server Error (500) - Potential application error')
                    elif resp.status_code == 403:
                        self.add_vulnerability('INFO', endpoint, method,
                                             'Forbidden (403) - Endpoint exists but access denied')
                    elif method == 'OPTIONS' and 'Allow' in resp.headers:
                        print(f"{Colors.OKCYAN}    Allowed Methods: {resp.headers['Allow']}{Colors.ENDC}")
                        endpoint_data['allowed_methods'] = resp.headers['Allow']

            except requests.exceptions.RequestException:
                pass

            # Rate limiting
            if self.options.get('delay'):
                time.sleep(self.options['delay'])

    def security_scan(self):
        """Run security-focused scans based on OWASP API Security Top 10"""
        print(f"\n{Colors.HEADER}[*] Running Security Scan (OWASP API Top 10)...{Colors.ENDC}")

        self.check_authentication()
        self.check_rate_limiting()
        self.check_security_headers()
        self.check_cors()
        self.check_injection()
        self.check_mass_assignment()

    def check_authentication(self):
        """Check for broken authentication"""
        print(f"\n{Colors.OKCYAN}[+] Testing Authentication Security...{Colors.ENDC}")

        auth_endpoints = ['/api/login', '/api/auth', '/api/token', '/login', '/auth']

        for endpoint in auth_endpoints:
            url = urljoin(self.target, endpoint)

            # Test without credentials
            try:
                resp = self.session.get(url, timeout=self.options.get('timeout', 10))
                if resp.status_code == 200:
                    self.add_vulnerability('HIGH', endpoint, 'GET',
                                         'Authentication endpoint accessible without credentials')
            except:
                pass

            # Test weak credentials
            weak_creds = [
                ('admin', 'admin'),
                ('admin', 'password'),
                ('user', 'user'),
                ('test', 'test')
            ]

            for username, password in weak_creds:
                try:
                    resp = self.session.post(
                        url,
                        json={'username': username, 'password': password},
                        timeout=self.options.get('timeout', 10)
                    )
                    if resp.status_code == 200 or 'token' in resp.text.lower():
                        self.add_vulnerability('CRITICAL', endpoint, 'POST',
                                             f'Weak credentials accepted: {username}:{password}')
                        print(f"{Colors.FAIL}[✗] CRITICAL: Weak credentials work on {endpoint}{Colors.ENDC}")
                except:
                    pass

    def check_rate_limiting(self):
        """Check for lack of rate limiting"""
        print(f"\n{Colors.OKCYAN}[+] Testing Rate Limiting...{Colors.ENDC}")

        test_url = self.target
        requests_count = 50

        try:
            start_time = time.time()
            responses = []

            for i in range(requests_count):
                resp = self.session.get(test_url, timeout=self.options.get('timeout', 10))
                responses.append(resp.status_code)

                if resp.status_code == 429:
                    print(f"{Colors.OKGREEN}[✓] Rate limiting detected after {i+1} requests{Colors.ENDC}")
                    return

            elapsed = time.time() - start_time
            print(f"{Colors.WARNING}[!] No rate limiting detected ({requests_count} requests in {elapsed:.2f}s){Colors.ENDC}")
            self.add_vulnerability('MEDIUM', self.target, 'GET',
                                 f'No rate limiting detected after {requests_count} requests')
        except:
            pass

    def check_security_headers(self):
        """Check for missing security headers"""
        print(f"\n{Colors.OKCYAN}[+] Checking Security Headers...{Colors.ENDC}")

        required_headers = {
            'Strict-Transport-Security': 'HSTS not implemented',
            'X-Content-Type-Options': 'X-Content-Type-Options not set',
            'X-Frame-Options': 'Clickjacking protection not enabled',
            'Content-Security-Policy': 'CSP not implemented',
            'X-XSS-Protection': 'XSS protection header missing'
        }

        try:
            resp = self.session.get(self.target, timeout=self.options.get('timeout', 10))

            for header, message in required_headers.items():
                if header not in resp.headers:
                    print(f"{Colors.WARNING}[!] Missing: {header}{Colors.ENDC}")
                    self.add_vulnerability('LOW', self.target, 'N/A', message)
                else:
                    print(f"{Colors.OKGREEN}[✓] Present: {header} = {resp.headers[header]}{Colors.ENDC}")
        except:
            pass

    def check_cors(self):
        """Check CORS configuration"""
        print(f"\n{Colors.OKCYAN}[+] Testing CORS Configuration...{Colors.ENDC}")

        dangerous_origins = ['https://evil.com', 'null']

        try:
            for origin in dangerous_origins:
                headers = {'Origin': origin}
                resp = self.session.get(
                    self.target,
                    headers=headers,
                    timeout=self.options.get('timeout', 10)
                )

                if 'Access-Control-Allow-Origin' in resp.headers:
                    acao = resp.headers['Access-Control-Allow-Origin']
                    if acao == '*' or acao == origin:
                        print(f"{Colors.FAIL}[✗] Permissive CORS: {acao}{Colors.ENDC}")
                        self.add_vulnerability('HIGH', self.target, 'GET',
                                             f'Permissive CORS policy: {acao}')
        except:
            pass

    def check_injection(self):
        """Check for injection vulnerabilities"""
        print(f"\n{Colors.OKCYAN}[+] Testing for Injection Vulnerabilities...{Colors.ENDC}")

        injection_payloads = [
            "' OR '1'='1",
            "1' OR '1'='1' --",
            "admin'--",
            "<script>alert(1)</script>",
            "${7*7}",
            "{{7*7}}",
            "../../../etc/passwd",
            "'; DROP TABLE users--"
        ]

        test_params = ['id', 'user', 'search', 'q', 'query', 'data']

        for endpoint_data in self.results['endpoints'][:5]:  # Test first 5 endpoints
            endpoint = endpoint_data['path']
            url = urljoin(self.target, endpoint)

            for param in test_params:
                for payload in injection_payloads:
                    try:
                        resp = self.session.get(
                            url,
                            params={param: payload},
                            timeout=self.options.get('timeout', 10)
                        )

                        # Check for error messages indicating injection
                        error_indicators = ['sql', 'mysql', 'syntax error', 'postgresql',
                                          'mongodb', 'exception', 'stack trace']

                        if any(indicator in resp.text.lower() for indicator in error_indicators):
                            print(f"{Colors.FAIL}[✗] Potential injection at {endpoint}?{param}={payload[:20]}...{Colors.ENDC}")
                            self.add_vulnerability('CRITICAL', endpoint, 'GET',
                                                 f'Potential injection vulnerability with parameter: {param}')
                            break
                    except:
                        pass

    def check_mass_assignment(self):
        """Check for mass assignment vulnerabilities"""
        print(f"\n{Colors.OKCYAN}[+] Testing for Mass Assignment...{Colors.ENDC}")

        # Test common endpoints with extra parameters
        test_endpoints = ['/api/users', '/api/user', '/api/profile', '/api/account']
        dangerous_params = ['admin', 'isAdmin', 'role', 'privileges', 'is_admin']

        for endpoint in test_endpoints:
            url = urljoin(self.target, endpoint)

            for param in dangerous_params:
                try:
                    payload = {param: True, 'username': 'test'}
                    resp = self.session.post(
                        url,
                        json=payload,
                        timeout=self.options.get('timeout', 10)
                    )

                    if resp.status_code in [200, 201] and param in resp.text:
                        print(f"{Colors.FAIL}[✗] Potential mass assignment: {endpoint} accepts '{param}'{Colors.ENDC}")
                        self.add_vulnerability('HIGH', endpoint, 'POST',
                                             f'Potential mass assignment - accepts parameter: {param}')
                except:
                    pass

    def add_vulnerability(self, severity: str, endpoint: str, method: str, description: str):
        """Add a vulnerability to results"""
        vuln = {
            'severity': severity,
            'endpoint': endpoint,
            'method': method,
            'description': description,
            'timestamp': datetime.now().isoformat()
        }
        self.results['vulnerabilities'].append(vuln)

    def generate_report(self):
        """Generate scan report"""
        print(f"\n{Colors.HEADER}{'='*70}")
        print("SCAN RESULTS")
        print(f"{'='*70}{Colors.ENDC}\n")

        # Summary
        print(f"{Colors.BOLD}Summary:{Colors.ENDC}")
        print(f"  Target: {self.target}")
        print(f"  Endpoints Found: {len(self.results['endpoints'])}")
        print(f"  Vulnerabilities Found: {len(self.results['vulnerabilities'])}")

        # Vulnerabilities by severity
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0, 'ERROR': 0}
        for vuln in self.results['vulnerabilities']:
            severity_counts[vuln['severity']] += 1

        print(f"\n{Colors.BOLD}Vulnerabilities by Severity:{Colors.ENDC}")
        if severity_counts['CRITICAL']:
            print(f"  {Colors.FAIL}CRITICAL: {severity_counts['CRITICAL']}{Colors.ENDC}")
        if severity_counts['HIGH']:
            print(f"  {Colors.FAIL}HIGH: {severity_counts['HIGH']}{Colors.ENDC}")
        if severity_counts['MEDIUM']:
            print(f"  {Colors.WARNING}MEDIUM: {severity_counts['MEDIUM']}{Colors.ENDC}")
        if severity_counts['LOW']:
            print(f"  {Colors.OKCYAN}LOW: {severity_counts['LOW']}{Colors.ENDC}")

        # Detailed vulnerabilities
        if self.results['vulnerabilities']:
            print(f"\n{Colors.BOLD}Detailed Findings:{Colors.ENDC}")
            for i, vuln in enumerate(self.results['vulnerabilities'], 1):
                color = Colors.FAIL if vuln['severity'] in ['CRITICAL', 'HIGH'] else Colors.WARNING
                print(f"\n{color}[{i}] {vuln['severity']}{Colors.ENDC}")
                print(f"    Endpoint: {vuln['method']} {vuln['endpoint']}")
                print(f"    Issue: {vuln['description']}")

        # Save to file if requested
        if self.options.get('output'):
            self.save_report()

    def save_report(self):
        """Save report to file"""
        output_format = self.options.get('format', 'json')
        output_file = self.options['output']

        try:
            if output_format == 'json':
                with open(output_file, 'w') as f:
                    json.dump(self.results, f, indent=2)
            elif output_format == 'txt':
                with open(output_file, 'w') as f:
                    f.write(f"API Scan Report\n")
                    f.write(f"Target: {self.target}\n")
                    f.write(f"Scan Time: {self.results['scan_time']}\n\n")
                    f.write(f"Endpoints Found: {len(self.results['endpoints'])}\n")
                    f.write(f"Vulnerabilities: {len(self.results['vulnerabilities'])}\n\n")

                    for vuln in self.results['vulnerabilities']:
                        f.write(f"[{vuln['severity']}] {vuln['method']} {vuln['endpoint']}\n")
                        f.write(f"  {vuln['description']}\n\n")

            print(f"\n{Colors.OKGREEN}[✓] Report saved to: {output_file}{Colors.ENDC}")
        except Exception as e:
            print(f"{Colors.FAIL}[✗] Failed to save report: {str(e)}{Colors.ENDC}")

def main():
    parser = argparse.ArgumentParser(
        description='APIScan - Advanced API Security Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full scan
  python apiscan.py -t https://api.example.com

  # Discovery scan only
  python apiscan.py -t https://api.example.com -s discovery

  # Security scan with authentication
  python apiscan.py -t https://api.example.com -s security --auth-token YOUR_TOKEN

  # Full scan with custom headers and output
  python apiscan.py -t https://api.example.com -H "User-Agent: Custom" -o report.json

  # Enumeration with threading
  python apiscan.py -t https://api.example.com -s enum --threads 20

Scan Types:
  discovery  - Discover API endpoints, documentation, and framework
  enum       - Enumerate common endpoints using wordlists
  security   - Run security tests (OWASP API Top 10)
  full       - Run all scan types (default)
        """
    )

    parser.add_argument('-t', '--target', required=True,
                       help='Target API URL (e.g., https://api.example.com)')
    parser.add_argument('-s', '--scan-type', default='full',
                       choices=['full', 'discovery', 'enum', 'security'],
                       help='Type of scan to perform (default: full)')
    parser.add_argument('-o', '--output',
                       help='Output file for scan results')
    parser.add_argument('-f', '--format', default='json',
                       choices=['json', 'txt'],
                       help='Output format (default: json)')
    parser.add_argument('--threads', type=int, default=10,
                       help='Number of threads for concurrent scanning (default: 10)')
    parser.add_argument('--timeout', type=int, default=10,
                       help='Request timeout in seconds (default: 10)')
    parser.add_argument('--delay', type=float,
                       help='Delay between requests in seconds')
    parser.add_argument('--auth-token',
                       help='Bearer token for authentication')
    parser.add_argument('--api-key',
                       help='API key for authentication')
    parser.add_argument('-H', '--header', action='append',
                       help='Custom header (can be used multiple times)')
    parser.add_argument('-k', '--insecure', action='store_true',
                       help='Allow insecure SSL connections')
    parser.add_argument('--user-agent',
                       help='Custom User-Agent string')

    args = parser.parse_args()

    # Parse custom headers
    headers = {}
    if args.header:
        for header in args.header:
            if ':' in header:
                key, value = header.split(':', 1)
                headers[key.strip()] = value.strip()

    if args.user_agent:
        headers['User-Agent'] = args.user_agent

    # Build options dictionary
    options = {
        'scan_type': args.scan_type,
        'output': args.output,
        'format': args.format,
        'threads': args.threads,
        'timeout': args.timeout,
        'delay': args.delay,
        'auth_token': args.auth_token,
        'api_key': args.api_key,
        'headers': headers,
        'insecure': args.insecure
    }

    # Run scanner
    try:
        scanner = APIScanner(args.target, options)
        scanner.run_scan()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.WARNING}[!] Scan interrupted by user{Colors.ENDC}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.FAIL}[✗] Error: {str(e)}{Colors.ENDC}")
        sys.exit(1)

if __name__ == '__main__':
    main()
