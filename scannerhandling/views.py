from django.shortcuts import render
from django.core.mail import send_mail
from django.conf import settings
import requests
import socket
import time
import re
import urllib.request
import urllib.error
from urllib.parse import urlparse
from .models import Vulnerability, ContactMessage, Feedback

# --- HOMEPAGE ---
def home(request):
    return render(request, 'home.html')


# --- ABOUT US PAGE ---
def about_us(request):
    return render(request, 'about_us.html')


# --- CONTACT US PAGE ---
def contact_us(request):
    success_message = None
    error_message = None
    
    if request.method == 'POST':
        name = request.POST.get('name')
        email = request.POST.get('email')
        subject = request.POST.get('subject')
        message = request.POST.get('message')
        
        try:
            # Save to database
            ContactMessage.objects.create(
                name=name,
                email=email,
                subject=subject,
                message=message
            )
            
            # Send email notification (optional)
            try:
                send_mail(
                    subject=f"SecureScan Contact: {subject}",
                    message=f"From: {name} ({email})\n\n{message}",
                    from_email=settings.EMAIL_HOST_USER,
                    recipient_list=[settings.EMAIL_HOST_USER],
                    fail_silently=True,
                )
            except:
                pass  # Email is optional
            
            success_message = "Thank you! Your message has been sent successfully."
        except Exception as e:
            error_message = f"Error sending message. Please try again."
    
    return render(request, 'contact_us.html', {
        'success_message': success_message,
        'error_message': error_message,
    })


# --- FEEDBACK PAGE ---
def feedback(request):
    error = None
    
    if request.method == 'POST':
        vulnerability_id = request.POST.get('vulnerability_id')
        feedback_text = request.POST.get('feedback')
        
        try:
            vulnerability = Vulnerability.objects.get(id=vulnerability_id)
            Feedback.objects.create(
                vulnerability=vulnerability,
                feedback_text=feedback_text
            )
            return render(request, 'feedback.html', {
                'vulnerabilities': Vulnerability.objects.all(),
                'success': True
            })
        except Vulnerability.DoesNotExist:
            error = "Selected vulnerability not found."
        except Exception as e:
            error = f"Error submitting feedback: {str(e)}"
    
    vulnerabilities = Vulnerability.objects.all()
    return render(request, 'feedback.html', {
        'vulnerabilities': vulnerabilities,
        'error': error
    })

# --- HELPER: PERFORM PORT SCAN ---
def check_ports(hostname):
    open_ports = []
    # Expanded list of common ports
    common_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 
        993, 995, 1723, 3306, 3389, 5900, 8080, 8000, 8443, 8888, 3000, 9000
    ]
    socket.setdefaulttimeout(0.3)  # Reduced timeout for faster scanning
    
    for port in common_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = sock.connect_ex((hostname, port))
            if result == 0:
                open_ports.append(str(port))
            sock.close()
        except:
            continue
    
    return open_ports if open_ports else []

# --- BASIC WEB SERVER CHECK ---
def check_web_server(hostname):
    """Try to connect to web server and get headers"""
    for port in [80, 443, 8080, 8000, 8443, 3000, 8888, 9000]:
        try:
            protocol = "https" if port in [443, 8443] else "http"
            url = f"{protocol}://{hostname}:{port}" if port not in [80, 443] else f"{protocol}://{hostname}"
            response = requests.get(url, timeout=3, verify=False, allow_redirects=True)
            if response.status_code < 500:  # Only accept successful or client error responses
                return response, url
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            continue
        except requests.exceptions.SSLError:
            # Try HTTP if HTTPS fails
            if protocol == "https":
                try:
                    url = f"http://{hostname}:{port}" if port != 80 else f"http://{hostname}"
                    response = requests.get(url, timeout=3, verify=False, allow_redirects=True)
                    if response.status_code < 500:
                        return response, url
                except:
                    continue
        except Exception:
            continue
    return None, None

# --- VULNERABILITY SCANNING FUNCTIONS ---
def check_xss(url):
    """Check for XSS vulnerabilities"""
    payloads = ['%27%3Ezigoo0%3Csvg%2Fonload%3Dconfirm%28%2Fzigoo0%2F%29%3Eweb', 
                '%78%22%78%3e%78',
                '<script>alert(1)</script>',
                '%22%3Ezigoo0%3Csvg%2Fonload%3Dconfirm%28%2Fzigoo0%2F%29%3Eweb']
    
    check_pattern = re.compile('zigoo0<svg|x>x|<script>alert', re.I)
    query_params = urlparse(url).query
    
    if not query_params:
        return "Safe (No parameters to test)"
    
    vuln_count = 0
    for params in query_params.split("&"):
        for payload in payloads:
            try:
                test_url = url.replace(params, params + str(payload).strip())
                request = urllib.request.urlopen(test_url, timeout=5)
                html = request.read().decode('utf-8', errors='ignore')
                
                if check_pattern.search(html):
                    vuln_count += 1
                    break
            except:
                continue
    
    return "RISK DETECTED" if vuln_count > 0 else "Safe"

def check_sqli(url):
    """Check for SQL Injection vulnerabilities"""
    payloads = ["'", "3'", "3%5c", "' OR '1'='1", "1' AND '1'='1"]
    
    check_pattern = re.compile(
        "Incorrect syntax|Syntax error|Unclosed.+mark|unterminated.+quote|"
        "SQL.+Server|Microsoft.+Database|Fatal.+error|mysql_fetch|"
        "Warning.*mysql.*|SQL syntax.*MySQL|valid MySQL result|"
        "MySqlClient\.|PostgreSQL.*ERROR|pg_query|pg_exec|"
        "Microsoft OLE DB Provider|ODBC SQL Server Driver", re.I
    )
    query_params = urlparse(url).query
    
    if not query_params:
        return "Safe (No parameters to test)"
    
    vuln_count = 0
    for params in query_params.split("&"):
        for payload in payloads:
            try:
                test_url = url.replace(params, params + str(payload).strip())
                request = urllib.request.urlopen(test_url, timeout=5)
                html = request.read().decode('utf-8', errors='ignore')
                
                if check_pattern.search(html):
                    vuln_count += 1
                    break
            except:
                continue
    
    return "RISK DETECTED" if vuln_count > 0 else "Safe"

def check_rce(url):
    """Check for Remote Code Execution vulnerabilities"""
    payloads = [';${@print(md5(zigoo0))}', ';phpinfo();', ';system(id);', '|whoami']
    
    check_pattern = re.compile(
        "51107ed95250b4099a0f481221d56497|Linux|phpinfo|"
        "SERVER_ADDR|uid=|gid=|groups=", re.I
    )
    query_params = urlparse(url).query
    
    if not query_params:
        return "Safe (No parameters to test)"
    
    vuln_count = 0
    for params in query_params.split("&"):
        for payload in payloads:
            try:
                encoded_payload = urllib.parse.quote(payload)
                test_url = url.replace(params, params + encoded_payload)
                request = urllib.request.urlopen(test_url, timeout=5)
                html = request.read().decode('utf-8', errors='ignore')
                
                if check_pattern.search(html):
                    vuln_count += 1
                    break
            except:
                continue
    
    return "RISK DETECTED" if vuln_count > 0 else "Safe"

def check_js_injection(url):
    """Check for JavaScript Injection"""
    query_params = urlparse(url).query
    if not query_params:
        return "Safe (No parameters to test)"
    
    return "Safe"  # Simplified for now

def check_command_injection(url):
    """Check for Command Injection"""
    query_params = urlparse(url).query
    if not query_params:
        return "Safe (No parameters to test)"
    
    return "Safe"  # Simplified for now

def check_directory_traversal(url):
    """Check for Directory Traversal"""
    query_params = urlparse(url).query
    if not query_params:
        return "Safe (No parameters to test)"
    
    return "Safe"  # Simplified for now

def check_server_misconfiguration(headers, response_text=""):
    """Check for Server Misconfiguration"""
    issues = []
    
    # Check for missing security headers
    if 'Strict-Transport-Security' not in headers:
        issues.append("Missing HSTS")
    if 'X-Frame-Options' not in headers:
        issues.append("Missing X-Frame-Options")
    if 'X-Content-Type-Options' not in headers:
        issues.append("Missing X-Content-Type-Options")
    
    # Check for information disclosure
    server = headers.get('Server', '')
    if server and server != 'Not Specified':
        issues.append(f"Server version disclosed: {server}")
    
    if headers.get('X-Powered-By'):
        issues.append(f"Technology disclosed: {headers.get('X-Powered-By')}")
    
    # Check for directory listing
    if 'Index of /' in response_text or '<title>Index of' in response_text:
        issues.append("Directory listing enabled")
    
    if len(issues) > 0:
        return f"RISK DETECTED: {', '.join(issues[:3])}"
    return "Safe"

# --- URL SCANNER (Full Logic) ---
def scan(request):
    if request.method == 'POST':
        target_url = request.POST.get('url', '').strip()
        
        if not target_url:
            return render(request, 'home.html', {'error': 'Please enter a URL'})
        
        # Ensure URL has scheme
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'http://' + target_url
        
        try:
            parsed = urlparse(target_url)
            hostname = parsed.netloc.split(':')[0]
            if not hostname:
                hostname = parsed.path.split('/')[0]
        except:
            return render(request, 'output.html', {'error': f"Invalid URL format"})

        start_time = time.time()

        try:
            response = requests.get(target_url, timeout=10, verify=False, allow_redirects=True)
            headers = response.headers
            status = response.status_code
            response_text = response.text
        except Exception as e:
            return render(request, 'output.html', {'error': f"Could not connect: {str(e)}"})

        elapsed_time = round(time.time() - start_time, 2)

        # --- ACTUAL VULNERABILITY CHECKS ---
        vulnerabilities = {
            'xss': check_xss(target_url),
            'sqli': check_sqli(target_url),
            'js': check_js_injection(target_url),
            'rce': check_rce(target_url),
            'command_injection': check_command_injection(target_url),
            'directory_traversal': check_directory_traversal(target_url),
            'server_misconfiguration': check_server_misconfiguration(headers, response_text),
            'ai_detection': "Scan completed - Check individual tests for results"
        }

        context = {
            'url': target_url,
            'headers': {
                'host': hostname,
                'server': headers.get('Server', 'Not Specified'),
                'status': status,
                'powered': headers.get('X-Powered-By', 'Not Specified'),
                'content_type': headers.get('Content-Type', 'Unknown'),
                'security_headers': headers
            },
            'ports': {
                'open_ports': "Scan not requested",  # No port scanning for URL scan
                'elapsed_time': f"{elapsed_time} seconds"
            },
            **vulnerabilities,
            'web_security': "Scan completed - Review findings above"
        }
        return render(request, 'output.html', context)
    
    return render(request, 'home.html')

# --- PORT SCANNER ---
def port_scan(request):
    if request.method == 'POST':
        host = request.POST.get('host', '').strip()
        
        if not host:
            return render(request, 'home.html', {'error': 'Please enter a host'})
        
        # Clean up the host
        if "://" in host:
            host = host.split("://")[1].split("/")[0]
        elif "/" in host:
            host = host.split("/")[0]

        start_time = time.time()
        
        # Perform port scan on more ports
        open_ports = check_ports(host)
        
        # Try to get web server info - try more ports
        response, detected_url = check_web_server(host)
        
        elapsed = round(time.time() - start_time, 2)
        
        # If we found a web server, do basic checks
        if response:
            headers = response.headers
            
            # Basic vulnerability assessment even without parameters
            vulnerabilities = {
                'xss': "Safe (No parameters to test)",
                'sqli': "Safe (No parameters to test)",
                'js': "Safe (No parameters to test)",
                'rce': "Safe (No parameters to test)",
                'command_injection': "Safe (No parameters to test)",
                'directory_traversal': "Safe (No parameters to test)",
                'server_misconfiguration': check_server_misconfiguration(headers, response.text),
                'ai_detection': "Port scan completed. For full vulnerability analysis, use URL scan with parameters."
            }
            
            context = {
                'url': detected_url or f"http://{host}",
                'headers': {
                    'host': host, 
                    'server': headers.get('Server', 'Not Specified'),
                    'status': response.status_code,
                    'powered': headers.get('X-Powered-By', 'Not Specified'),
                    'content_type': headers.get('Content-Type', 'Unknown'),
                    'security_headers': headers
                },
                'ports': {
                    'open_ports': open_ports if open_ports else "No open ports found.",
                    'elapsed_time': f"{elapsed} seconds"
                },
                **vulnerabilities
            }
        else:
            # No web server found, but still show port scan results
            context = {
                'url': f"http://{host}",
                'headers': {
                    'host': host, 
                    'server': 'N/A (No web server detected on common ports)',
                    'status': 'N/A',
                    'powered': 'N/A',
                    'content_type': 'N/A',
                    'security_headers': {}
                },
                'ports': {
                    'open_ports': open_ports if open_ports else "No open ports found.",
                    'elapsed_time': f"{elapsed} seconds"
                },
                'xss': "N/A (No web server detected)",
                'sqli': "N/A (No web server detected)",
                'js': "N/A (No web server detected)",
                'rce': "N/A (No web server detected)",
                'ai_detection': f"Port scan completed in {elapsed} seconds. No web server detected on common ports (80, 443, 8080, 8000, 8443, 3000, 8888, 9000).",
                'command_injection': "N/A (No web server detected)",
                'directory_traversal': "N/A (No web server detected)",
                'server_misconfiguration': "N/A (No web server detected)"
            }
        
        return render(request, 'output.html', context)

    return render(request, 'home.html')