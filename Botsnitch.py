#!/usr/bin/env python3
"""
╔════════════════════════════════════════════════════════════════════════════╗
║                        🕵️  B O T S N I T C H                              ║
║                  Robots.txt Surveillance Tool                              ║
║               with Domain Search & WHOIS Lookup                            ║
║                     Created by ATAF_PNG                                    ║
╚════════════════════════════════════════════════════════════════════════════╝
"""

import requests
import sys
import argparse
from urllib.parse import urlparse, urljoin
from typing import Optional, Dict, List, Tuple
import concurrent.futures
import time
import json
import os
from datetime import datetime
import csv
from colorama import init, Fore, Style
import socket
import whois
import dns.resolver
import ssl
import ipaddress

# Initialize colorama for cross-platform colored output
init(autoreset=True)

def simple_prompt():
    """Simple prompt for URL/domain input"""
    print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}🤖 BOTSNITCH - Robots.txt & Domain Intelligence Tool{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
    
    print(f"\n{Fore.WHITE}What would you like to do?{Style.RESET_ALL}")
    print(f"  1. {Fore.GREEN}Investigate a domain (DNS, SSL, WHOIS, robots.txt){Style.RESET_ALL}")
    print(f"  2. {Fore.CYAN}Fetch robots.txt only{Style.RESET_ALL}")
    print(f"  3. {Fore.YELLOW}Process multiple domains from file{Style.RESET_ALL}")
    print(f"  4. {Fore.RED}Exit{Style.RESET_ALL}")
    
    try:
        choice = input(f"\n{Fore.GREEN}Enter choice (1-4): {Style.RESET_ALL}").strip()
        
        if choice == '1':
            domain = input(f"{Fore.CYAN}Enter domain to investigate: {Style.RESET_ALL}").strip()
            if domain:
                return {'mode': 'search', 'domain': domain, 'detailed': True}
            else:
                print(f"{Fore.RED}No domain entered. Exiting.{Style.RESET_ALL}")
                sys.exit(1)
        elif choice == '2':
            domain = input(f"{Fore.CYAN}Enter domain for robots.txt: {Style.RESET_ALL}").strip()
            if domain:
                return {'mode': 'robots', 'domain': domain}
            else:
                print(f"{Fore.RED}No domain entered. Exiting.{Style.RESET_ALL}")
                sys.exit(1)
        elif choice == '3':
            filename = input(f"{Fore.CYAN}Enter filename with domains: {Style.RESET_ALL}").strip()
            if filename:
                return {'mode': 'batch', 'file': filename}
            else:
                print(f"{Fore.RED}No filename entered. Exiting.{Style.RESET_ALL}")
                sys.exit(1)
        elif choice == '4':
            print(f"{Fore.YELLOW}👋 Goodbye!{Style.RESET_ALL}")
            sys.exit(0)
        else:
            print(f"{Fore.RED}Invalid choice. Exiting.{Style.RESET_ALL}")
            sys.exit(1)
            
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}👋 Goodbye!{Style.RESET_ALL}")
        sys.exit(0)
    
    return None

class DomainInfo:
    """Domain information and lookup class"""
    
    @staticmethod
    def get_whois_info(domain: str) -> Dict:
        """Get WHOIS information for a domain"""
        try:
            w = whois.whois(domain)
            return {
                'registrar': w.registrar,
                'creation_date': str(w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'name_servers': w.name_servers,
                'status': w.status,
                'emails': w.emails,
                'org': w.org,
                'country': w.country,
            }
        except Exception as e:
            return {'error': str(e)}
    
    @staticmethod
    def get_dns_records(domain: str) -> Dict:
        """Get DNS records for a domain"""
        records = {}
        try:
            # A records
            try:
                a_records = dns.resolver.resolve(domain, 'A')
                records['A'] = [str(r) for r in a_records]
            except:
                records['A'] = []
            
            # MX records
            try:
                mx_records = dns.resolver.resolve(domain, 'MX')
                records['MX'] = [str(r.exchange) for r in mx_records]
            except:
                records['MX'] = []
            
            # NS records
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                records['NS'] = [str(r) for r in ns_records]
            except:
                records['NS'] = []
            
            # TXT records
            try:
                txt_records = dns.resolver.resolve(domain, 'TXT')
                records['TXT'] = [str(r) for r in txt_records]
            except:
                records['TXT'] = []
                
        except Exception as e:
            records['error'] = str(e)
        
        return records
    
    @staticmethod
    def get_ip_info(ip: str) -> Dict:
        """Get information about an IP address"""
        try:
            # Check if it's a private IP
            ip_obj = ipaddress.ip_address(ip)
            is_private = ip_obj.is_private
            
            # Get hostname
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                hostname = None
            
            return {
                'ip': ip,
                'version': ip_obj.version,
                'is_private': is_private,
                'hostname': hostname,
                'is_loopback': ip_obj.is_loopback,
                'is_multicast': ip_obj.is_multicast,
                'is_reserved': ip_obj.is_reserved,
            }
        except Exception as e:
            return {'error': str(e)}
    
    @staticmethod
    def get_ssl_info(domain: str) -> Dict:
        """Get SSL certificate information"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Parse certificate
                    issuer = dict(x[0] for x in cert['issuer'])
                    subject = dict(x[0] for x in cert['subject'])
                    
                    return {
                        'issuer': issuer.get('organizationName', 'Unknown'),
                        'subject': subject.get('commonName', 'Unknown'),
                        'version': cert.get('version'),
                        'serialNumber': cert.get('serialNumber'),
                        'notBefore': cert.get('notBefore'),
                        'notAfter': cert.get('notAfter'),
                        'has_ssl': True,
                    }
        except:
            return {'has_ssl': False}
    
    @staticmethod
    def get_domain_ip(domain: str) -> List[str]:
        """Get IP addresses for a domain"""
        try:
            ips = []
            # Get A records
            a_records = dns.resolver.resolve(domain, 'A')
            for r in a_records:
                ips.append(str(r))
            return ips
        except:
            return []

class Botsnitch:
    def __init__(self, timeout: int = 10, user_agent: str = None):
        """
        Initialize Botsnitch surveillance tool
        
        Args:
            timeout: Request timeout in seconds
            user_agent: Custom User-Agent string
        """
        self.timeout = timeout
        self.user_agent = user_agent or "Botsnitch/2.0 (+https://github.com/ATAF_PNG)"
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': self.user_agent,
            'Accept': 'text/plain,text/html,*/*'
        })
        self.results = []
        self.domain_cache = {}  # Cache for domain lookups
        self.stats = {
            'total': 0,
            'success': 0,
            'failed': 0,
            'start_time': None,
            'end_time': None
        }
    
    def _print_banner(self):
        """Display Botsnitch banner with ASCII art"""
        banner = f"""
{Fore.CYAN}
██████╗  ██████╗ ████████╗███████╗███╗   ██╗██╗████████╗ ██████╗██╗  ██╗
██╔══██╗██╔═══██╗╚══██╔══╝██╔════╝████╗  ██║██║╚══██╔══╝██╔════╝██║  ██║
██████╔╝██║   ██║   ██║   ███████╗██╔██╗ ██║██║   ██║   ██║     ███████║
██╔══██╗██║   ██║   ██║   ╚════██║██║╚██╗██║██║   ██║   ██║     ██╔══██║
██████╔╝╚██████╔╝   ██║   ███████║██║ ╚████║██║   ██║   ╚██████╗██║  ██║
╚═════╝  ╚═════╝    ╚═╝   ╚══════╝╚═╝  ╚═══╝╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
{Style.RESET_ALL}
{Fore.YELLOW}╔════════════════════════════════════════════════════════════════════════════╗{Style.RESET_ALL}
{Fore.YELLOW}║               🕵️  ROBOTS.TXT SURVEILLANCE + DOMAIN INTEL                  ║{Style.RESET_ALL}
{Fore.YELLOW}║                    Created by {Fore.RED}ATAF_PNG{Fore.YELLOW}                               ║{Style.RESET_ALL}
{Fore.YELLOW}╚════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
        """
        print(banner)
    
    def _print_loading(self, text: str):
        """Print a loading message"""
        print(f"{Fore.CYAN}[*] {text}{Style.RESET_ALL}")
    
    def search_domain(self, domain: str, detailed: bool = False) -> Dict:
        """
        Perform comprehensive domain search and analysis
        
        Args:
            domain: Domain to search
            detailed: Whether to perform detailed lookups
            
        Returns:
            Dictionary with domain information
        """
        print(f"\n{Fore.CYAN}[*] Investigating domain: {domain}{Style.RESET_ALL}")
        
        # Check cache first
        if domain in self.domain_cache:
            return self.domain_cache[domain]
        
        result = {
            'domain': domain,
            'timestamp': datetime.now().isoformat(),
            'basic_info': {},
            'dns_info': {},
            'ssl_info': {},
            'whois_info': {},
            'ip_info': {},
            'robots_info': {},
            'alive': False,
            'errors': []
        }
        
        try:
            # Clean domain
            clean_domain = domain.strip().lower()
            if clean_domain.startswith(('http://', 'https://')):
                clean_domain = clean_domain.split('://')[1]
            clean_domain = clean_domain.split('/')[0]
            
            result['clean_domain'] = clean_domain
            
            # Get IP addresses
            self._print_loading("Resolving IP addresses...")
            ips = DomainInfo.get_domain_ip(clean_domain)
            result['basic_info']['ips'] = ips
            
            if ips:
                result['alive'] = True
                # Get info for first IP
                if detailed and ips:
                    result['ip_info'] = DomainInfo.get_ip_info(ips[0])
            
            # Get DNS records
            self._print_loading("Querying DNS records...")
            result['dns_info'] = DomainInfo.get_dns_records(clean_domain)
            
            # Get SSL info
            self._print_loading("Checking SSL certificate...")
            result['ssl_info'] = DomainInfo.get_ssl_info(clean_domain)
            
            # Get WHOIS info (if detailed)
            if detailed:
                self._print_loading("Performing WHOIS lookup...")
                result['whois_info'] = DomainInfo.get_whois_info(clean_domain)
            
            # Try to fetch robots.txt
            self._print_loading("Snitching for robots.txt...")
            robots_result = self.fetch_robots_txt(clean_domain)
            result['robots_info'] = {
                'has_robots': robots_result['status_code'] == 200,
                'status_code': robots_result['status_code'],
                'url': robots_result['url'],
                'size': robots_result['size_bytes'],
                'disallowed_count': len(robots_result['disallowed_paths']),
                'error': robots_result['error']
            }
            
            # Additional checks
            result['basic_info']['has_mx'] = len(result['dns_info'].get('MX', [])) > 0
            result['basic_info']['has_txt'] = len(result['dns_info'].get('TXT', [])) > 0
            result['basic_info']['ip_count'] = len(ips)
            
        except Exception as e:
            result['errors'].append(str(e))
        
        # Cache the result
        self.domain_cache[domain] = result
        
        return result
    
    def batch_domain_search(self, domains: List[str], detailed: bool = False, max_workers: int = 3) -> List[Dict]:
        """
        Search multiple domains in batch
        
        Args:
            domains: List of domains to search
            detailed: Whether to perform detailed lookups
            max_workers: Maximum concurrent workers
            
        Returns:
            List of domain results
        """
        results = []
        
        print(f"{Fore.CYAN}[*] Processing {len(domains)} domain(s)...{Style.RESET_ALL}")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_domain = {
                executor.submit(self.search_domain, domain, detailed): domain 
                for domain in domains
            }
            
            for future in concurrent.futures.as_completed(future_to_domain):
                domain = future_to_domain[future]
                try:
                    result = future.result()
                    results.append(result)
                    status = f"{Fore.GREEN}✅" if result['alive'] else f"{Fore.RED}❌"
                    print(f"{status} {domain}{Style.RESET_ALL}")
                except Exception as e:
                    print(f"{Fore.RED}❌ {domain}: {e}{Style.RESET_ALL}")
        
        return results
    
    def display_domain_info(self, domain_result: Dict, detailed: bool = False):
        """Display domain information in formatted output"""
        domain = domain_result['domain']
        
        print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}🌐 DOMAIN INVESTIGATION: {domain}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
        
        # Basic status
        if domain_result['alive']:
            print(f"{Fore.GREEN}✅ DOMAIN IS LIVE{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}❌ DOMAIN APPEARS OFFLINE{Style.RESET_ALL}")
        
        # IP Information
        ips = domain_result['basic_info'].get('ips', [])
        if ips:
            print(f"\n{Fore.CYAN}📡 IP ADDRESSES ({len(ips)}):{Style.RESET_ALL}")
            for ip in ips[:3]:  # Show first 3 IPs
                print(f"   └ {ip}")
            if len(ips) > 3:
                print(f"   └ ... and {len(ips) - 3} more")
        
        # DNS Information
        dns_info = domain_result['dns_info']
        if not dns_info.get('error'):
            print(f"\n{Fore.CYAN}🔗 DNS RECORDS:{Style.RESET_ALL}")
            
            if dns_info.get('A'):
                print(f"   A: {', '.join(dns_info['A'][:3])}")
                if len(dns_info['A']) > 3:
                    print(f"      ... and {len(dns_info['A']) - 3} more")
            
            if dns_info.get('MX'):
                print(f"   MX: {', '.join(dns_info['MX'][:2])}")
            
            if dns_info.get('NS'):
                print(f"   NS: {', '.join(dns_info['NS'][:2])}")
            
            if dns_info.get('TXT'):
                print(f"   TXT: {len(dns_info['TXT'])} record(s) found")
        
        # SSL Information
        ssl_info = domain_result['ssl_info']
        if ssl_info.get('has_ssl'):
            print(f"\n{Fore.GREEN}🔐 SSL CERTIFICATE:{Style.RESET_ALL}")
            print(f"   Issuer: {ssl_info.get('issuer', 'Unknown')}")
            print(f"   Subject: {ssl_info.get('subject', 'Unknown')}")
            if ssl_info.get('notAfter'):
                print(f"   Expires: {ssl_info['notAfter']}")
        else:
            print(f"\n{Fore.RED}🔓 NO SSL CERTIFICATE DETECTED{Style.RESET_ALL}")
        
        # Robots.txt Information
        robots_info = domain_result['robots_info']
        print(f"\n{Fore.CYAN}🤖 ROBOTS.TXT:{Style.RESET_ALL}")
        if robots_info['has_robots']:
            print(f"   {Fore.GREEN}✅ FOUND{Style.RESET_ALL}")
            print(f"   URL: {robots_info['url']}")
            print(f"   Size: {robots_info['size']} bytes")
            print(f"   Disallowed paths: {robots_info['disallowed_count']}")
        else:
            status_msg = robots_info.get('error', f"Status: {robots_info['status_code']}")
            print(f"   {Fore.RED}❌ NOT FOUND{Style.RESET_ALL} ({status_msg})")
        
        # WHOIS Information (if detailed)
        if detailed and domain_result['whois_info']:
            whois_info = domain_result['whois_info']
            if not whois_info.get('error'):
                print(f"\n{Fore.CYAN}📋 WHOIS INFORMATION:{Style.RESET_ALL}")
                
                if whois_info.get('registrar'):
                    print(f"   Registrar: {whois_info['registrar']}")
                
                if whois_info.get('creation_date'):
                    print(f"   Created: {whois_info['creation_date']}")
                
                if whois_info.get('expiration_date'):
                    print(f"   Expires: {whois_info['expiration_date']}")
                
                if whois_info.get('org'):
                    print(f"   Organization: {whois_info['org']}")
                
                if whois_info.get('country'):
                    print(f"   Country: {whois_info['country']}")
        
        # Security Assessment
        print(f"\n{Fore.YELLOW}🔍 SECURITY ASSESSMENT:{Style.RESET_ALL}")
        
        # Check for common issues
        issues = []
        
        if not robots_info['has_robots']:
            issues.append("No robots.txt file found")
        
        if not ssl_info.get('has_ssl'):
            issues.append("No SSL certificate detected")
        
        if not domain_result['basic_info'].get('has_mx'):
            issues.append("No MX records (may not handle email)")
        
        if issues:
            for issue in issues:
                print(f"   ⚠️  {issue}")
        else:
            print(f"   {Fore.GREEN}✅ No major issues detected{Style.RESET_ALL}")
        
        print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
    
    def fetch_robots_txt(self, domain: str) -> Dict[str, Optional[str]]:
        """
        Fetch robots.txt from a domain
        
        Args:
            domain: Domain name (with or without protocol)
            
        Returns:
            Dictionary with results and metadata
        """
        # Clean domain input
        domain = domain.strip().lower()
        if domain.startswith(('http://', 'https://')):
            domain = domain.split('://')[1]
        domain = domain.split('/')[0]  # Remove paths if present
        
        urls_to_try = [f'https://{domain}', f'http://{domain}']
        
        result = {
            'domain': domain,
            'url': None,
            'content': None,
            'status_code': None,
            'error': None,
            'size_bytes': 0,
            'lines': 0,
            'protocol': None,
            'fetch_time': None,
            'sitemap_urls': [],
            'disallowed_paths': [],
            'allowed_paths': [],
            'crawl_delay': None,
            'user_agents': [],
            'crawl_directives': [],
            'wildcards': [],
            'has_wildcards': False,
            'timestamp': datetime.now().isoformat()
        }
        
        start_time = time.time()
        
        for url in urls_to_try:
            robots_url = urljoin(url.rstrip('/') + '/', 'robots.txt')
            
            try:
                response = self.session.get(
                    robots_url,
                    timeout=self.timeout,
                    allow_redirects=True,
                    stream=True
                )
                
                result['url'] = robots_url
                result['status_code'] = response.status_code
                result['protocol'] = urlparse(url).scheme
                result['fetch_time'] = time.time() - start_time
                
                if response.status_code == 200:
                    content = response.text
                    result['content'] = content
                    result['size_bytes'] = len(response.content)
                    result['lines'] = len(content.splitlines())
                    
                    # Analyze robots.txt content
                    self._analyze_robots_content(content, result)
                    
                    # Security analysis
                    self._security_analysis(result)
                    
                elif response.status_code == 404:
                    result['error'] = "File not found (404)"
                    result['content'] = "No robots.txt file found"
                elif response.status_code == 403:
                    result['error'] = "Access forbidden (403)"
                    result['content'] = "Access to robots.txt forbidden"
                else:
                    result['error'] = f"HTTP {response.status_code}"
                
                break
                
            except requests.exceptions.SSLError:
                if url.startswith('https://'):
                    continue
                result['error'] = "SSL Certificate Error"
                break
                
            except requests.exceptions.ConnectionError:
                result['error'] = "Connection Failed"
                break
                
            except requests.exceptions.Timeout:
                result['error'] = f"Timeout ({self.timeout}s)"
                break
                
            except Exception as e:
                result['error'] = str(e)
                break
        
        self.results.append(result)
        self._update_stats(result)
        return result
    
    def _analyze_robots_content(self, content: str, result: dict):
        """Analyze robots.txt content for useful information"""
        lines = content.split('\n')
        current_user_agent = None
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            
            # Skip comments and empty lines
            if not line or line.startswith('#'):
                continue
            
            # Convert to lowercase for case-insensitive matching
            line_lower = line.lower()
            
            # User-agent
            if line_lower.startswith('user-agent:'):
                current_user_agent = line.split(':', 1)[1].strip()
                if current_user_agent and current_user_agent not in result['user_agents']:
                    result['user_agents'].append(current_user_agent)
            
            # Disallow
            elif line_lower.startswith('disallow:'):
                path = line.split(':', 1)[1].strip()
                if path:
                    if path not in result['disallowed_paths']:
                        result['disallowed_paths'].append(path)
                    result['crawl_directives'].append({
                        'type': 'disallow',
                        'path': path,
                        'user_agent': current_user_agent,
                        'line': line_num
                    })
                    # Check for wildcards
                    if '*' in path or '$' in path:
                        result['wildcards'].append(path)
                        result['has_wildcards'] = True
            
            # Allow
            elif line_lower.startswith('allow:'):
                path = line.split(':', 1)[1].strip()
                if path and path not in result['allowed_paths']:
                    result['allowed_paths'].append(path)
                result['crawl_directives'].append({
                    'type': 'allow',
                    'path': path,
                    'user_agent': current_user_agent,
                    'line': line_num
                })
            
            # Crawl-delay
            elif line_lower.startswith('crawl-delay:'):
                delay = line.split(':', 1)[1].strip()
                if delay:
                    result['crawl_delay'] = delay
                    result['crawl_directives'].append({
                        'type': 'crawl-delay',
                        'value': delay,
                        'user_agent': current_user_agent,
                        'line': line_num
                    })
            
            # Sitemap
            elif line_lower.startswith('sitemap:'):
                sitemap_url = line.split(':', 1)[1].strip()
                if sitemap_url and sitemap_url not in result['sitemap_urls']:
                    result['sitemap_urls'].append(sitemap_url)
    
    def _security_analysis(self, result: dict):
        """Perform basic security analysis on robots.txt"""
        security_notes = []
        
        # Check for sensitive paths
        sensitive_patterns = [
            '/admin', '/wp-admin', '/administrator', '/cgi-bin',
            '/config', '/database', '/backup', '/logs', '/private',
            '/secret', '/api', '/internal', '/test', '/dev'
        ]
        
        for pattern in sensitive_patterns:
            for path in result['disallowed_paths']:
                if pattern in path.lower():
                    security_notes.append(f"Disallows access to potentially sensitive path: {path}")
                    break
        
        # Check if robots.txt is too permissive
        if len(result['disallowed_paths']) == 0 and result['status_code'] == 200:
            security_notes.append("No disallowed paths found - robots.txt might be too permissive")
        
        # Check for wildcards
        if result['has_wildcards']:
            security_notes.append(f"Contains {len(result['wildcards'])} wildcard pattern(s)")
        
        if security_notes:
            result['security_notes'] = security_notes
    
    def _update_stats(self, result: dict):
        """Update statistics"""
        self.stats['total'] += 1
        if result['status_code'] == 200:
            self.stats['success'] += 1
        else:
            self.stats['failed'] += 1
    
    def display_robots_result(self, result: Dict, verbose: bool = False, show_all: bool = False):
        """Display robots.txt result in formatted output"""
        print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
        
        if result['status_code'] == 200:
            status_color = Fore.GREEN
            status_icon = "🟢"
        elif result['status_code'] == 404:
            status_color = Fore.YELLOW
            status_icon = "🟡"
        else:
            status_color = Fore.RED
            status_icon = "🔴"
        
        print(f"{status_icon} {Fore.WHITE}Target:{Style.RESET_ALL} {result['domain']}")
        print(f"{Fore.CYAN}╞{'─' * 68}╡{Style.RESET_ALL}")
        
        if result['error']:
            print(f"{Fore.RED}❌ Error: {result['error']}{Style.RESET_ALL}")
            if result['url']:
                print(f"{Fore.CYAN}🌐 URL: {result['url']}{Style.RESET_ALL}")
            return
        
        print(f"{status_color}✅ Status: HTTP {result['status_code']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}🔗 URL: {result['url']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}📊 Size: {result['size_bytes']} bytes | 📄 Lines: {result['lines']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}⚡ Fetch Time: {result['fetch_time']:.2f}s | 🔐 Protocol: {result['protocol']}{Style.RESET_ALL}")
        
        # User Agents
        if result['user_agents']:
            agents = result['user_agents']
            print(f"{Fore.YELLOW}🤖 User-Agents ({len(agents)}):{Style.RESET_ALL}")
            for agent in agents[:3]:
                print(f"   └ {agent}")
            if len(agents) > 3:
                print(f"   └ ... and {len(agents) - 3} more")
        
        # Disallowed Paths
        if result['disallowed_paths']:
            paths = result['disallowed_paths']
            print(f"{Fore.RED}🚫 Disallowed Paths ({len(paths)}):{Style.RESET_ALL}")
            if verbose or show_all:
                for path in paths[:10]:
                    print(f"   └ {path}")
                if len(paths) > 10:
                    print(f"   └ ... and {len(paths) - 10} more")
            else:
                if paths:
                    print(f"   └ {paths[0]}")
                if len(paths) > 1:
                    print(f"   └ ... and {len(paths) - 1} more")
        
        # Show content if verbose
        if verbose and result['content'] and len(result['content']) > 0:
            print(f"\n{Fore.CYAN}{'─' * 40} CONTENT {'─' * 40}{Style.RESET_ALL}")
            content_preview = result['content'][:500]
            lines = content_preview.split('\n')
            for i, line in enumerate(lines[:10]):
                print(f"{i+1:3d}: {line}")
            if len(result['content']) > 500:
                print(f"{Fore.CYAN}... [content truncated] ...{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'─' * 88}{Style.RESET_ALL}")
        
        print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")

def main():
    """Main CLI interface for Botsnitch"""
    parser = argparse.ArgumentParser(
        description='BOTSNITCH - Robots.txt surveillance & domain intelligence tool by ATAF_PNG',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Command line mode
  %(prog)s --search example.com
  %(prog)s example.com
  %(prog)s -f domains.txt
  
  # Interactive mode (run without arguments)
  %(prog)s
        """
    )
    
    # Main mode arguments
    parser.add_argument('domains', nargs='*', help='Domain(s) to analyze')
    parser.add_argument('--search', action='store_true', 
                       help='Perform full domain investigation')
    parser.add_argument('--detailed', action='store_true', 
                       help='Include detailed lookups (WHOIS, etc.)')
    parser.add_argument('-f', '--file', help='File containing list of domains')
    parser.add_argument('-v', '--verbose', action='store_true', 
                       help='Show detailed output')
    parser.add_argument('-w', '--workers', type=int, default=5, 
                       help='Number of concurrent workers (default: 5)')
    parser.add_argument('-t', '--timeout', type=int, default=10, 
                       help='Request timeout in seconds (default: 10)')
    parser.add_argument('--save', help='Save results to file')
    parser.add_argument('--csv', action='store_true', help='Save as CSV format')
    parser.add_argument('--txt', action='store_true', help='Save as text format')
    parser.add_argument('--json', action='store_true', help='Save as JSON format')
    parser.add_argument('--quiet', action='store_true', help='Minimal output')
    
    args = parser.parse_args()
    
    # Initialize Botsnitch
    snitch = Botsnitch(timeout=args.timeout)
    
    if not args.quiet:
        snitch._print_banner()
    
    # If no arguments provided, use interactive mode
    if len(sys.argv) == 1:
        user_input = simple_prompt()
        
        if user_input['mode'] == 'search':
            result = snitch.search_domain(user_input['domain'], user_input.get('detailed', False))
            snitch.display_domain_info(result, user_input.get('detailed', False))
        
        elif user_input['mode'] == 'robots':
            result = snitch.fetch_robots_txt(user_input['domain'])
            snitch.display_robots_result(result, verbose=True)
        
        elif user_input['mode'] == 'batch':
            try:
                with open(user_input['file'], 'r') as f:
                    domains = [line.strip() for line in f if line.strip()]
                
                print(f"{Fore.CYAN}[*] Processing {len(domains)} domains from file...{Style.RESET_ALL}")
                print(f"{Fore.WHITE}Choose mode:{Style.RESET_ALL}")
                print(f"  1. {Fore.GREEN}Domain investigation{Style.RESET_ALL}")
                print(f"  2. {Fore.CYAN}Robots.txt only{Style.RESET_ALL}")
                
                choice = input(f"{Fore.GREEN}Enter choice (1-2): {Style.RESET_ALL}").strip()
                
                if choice == '1':
                    print(f"{Fore.CYAN}[*] Starting domain investigations...{Style.RESET_ALL}")
                    detailed_choice = input(f"{Fore.GREEN}Detailed lookups? (y/n): {Style.RESET_ALL}").strip().lower()
                    detailed = detailed_choice == 'y'
                    results = snitch.batch_domain_search(domains, detailed, max_workers=args.workers)
                    
                    # Display summary
                    alive_count = sum(1 for r in results if r['alive'])
                    robots_count = sum(1 for r in results if r['robots_info']['has_robots'])
                    
                    print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
                    print(f"{Fore.YELLOW}📊 BATCH PROCESSING SUMMARY{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
                    print(f"{Fore.WHITE}Total Domains: {len(results)}{Style.RESET_ALL}")
                    print(f"{Fore.GREEN}Live Domains: {alive_count}{Style.RESET_ALL}")
                    print(f"{Fore.GREEN}Robots.txt Found: {robots_count}{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
                
                elif choice == '2':
                    print(f"{Fore.CYAN}[*] Fetching robots.txt for all domains...{Style.RESET_ALL}")
                    for domain in domains:
                        print(f"\n{Fore.CYAN}[*] Processing: {domain}{Style.RESET_ALL}")
                        result = snitch.fetch_robots_txt(domain)
                        snitch.display_robots_result(result, verbose=False)
                        
                    # Show summary
                    print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
                    print(f"{Fore.YELLOW}📊 ROBOTS.TXT FETCH SUMMARY{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
                    print(f"{Fore.WHITE}Total Domains: {len(domains)}{Style.RESET_ALL}")
                    print(f"{Fore.GREEN}Successful: {snitch.stats['success']}{Style.RESET_ALL}")
                    print(f"{Fore.RED}Failed: {snitch.stats['failed']}{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
                
            except FileNotFoundError:
                print(f"{Fore.RED}Error: File '{user_input['file']}' not found.{Style.RESET_ALL}")
                sys.exit(1)
        
        return
    
    # Command line mode
    if args.search:
        # DOMAIN SEARCH MODE
        print(f"{Fore.CYAN}[*] Starting Domain Investigation Mode{Style.RESET_ALL}")
        
        # Collect domains
        search_domains = []
        
        if args.domains:
            search_domains.extend(args.domains)
        
        if args.file:
            try:
                with open(args.file, 'r') as f:
                    file_domains = [line.strip() for line in f if line.strip()]
                    search_domains.extend(file_domains)
            except FileNotFoundError:
                print(f"{Fore.RED}Error: File '{args.file}' not found.{Style.RESET_ALL}")
                return
        
        if not search_domains:
            print(f"{Fore.YELLOW}No domains specified. Use -h for help.{Style.RESET_ALL}")
            return
        
        # Remove duplicates
        search_domains = list(set(search_domains))
        
        if not args.quiet:
            print(f"{Fore.CYAN}[*] Investigating {len(search_domains)} domain(s){Style.RESET_ALL}")
        
        # Perform search
        detailed = args.detailed
        if len(search_domains) == 1:
            result = snitch.search_domain(search_domains[0], detailed)
            snitch.display_domain_info(result, detailed)
        else:
            results = snitch.batch_domain_search(search_domains, detailed, max_workers=args.workers)
    
    else:
        # ROBOTS.TXT MODE (default)
        print(f"{Fore.CYAN}[*] Starting Robots.txt Surveillance Mode{Style.RESET_ALL}")
        
        # Collect domains
        domains = []
        
        if args.domains:
            domains.extend(args.domains)
        
        if args.file:
            try:
                with open(args.file, 'r') as f:
                    file_domains = [line.strip() for line in f if line.strip()]
                    domains.extend(file_domains)
            except FileNotFoundError:
                print(f"{Fore.RED}Error: File '{args.file}' not found.{Style.RESET_ALL}")
                return
        
        if not domains:
            print(f"{Fore.YELLOW}No domains specified. Use -h for help.{Style.RESET_ALL}")
            return
        
        # Remove duplicates
        domains = list(set(domains))
        
        if not args.quiet:
            print(f"{Fore.CYAN}[*] Targeting {len(domains)} domain(s){Style.RESET_ALL}")
        
        # Fetch robots.txt
        if len(domains) == 1:
            result = snitch.fetch_robots_txt(domains[0])
            snitch.display_robots_result(result, verbose=args.verbose)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
                future_to_domain = {
                    executor.submit(snitch.fetch_robots_txt, domain): domain 
                    for domain in domains
                }
                
                for future in concurrent.futures.as_completed(future_to_domain):
                    domain = future_to_domain[future]
                    try:
                        result = future.result()
                        status_icon = f"{Fore.GREEN}✅" if result['status_code'] == 200 else f"{Fore.RED}❌"
                        print(f"{status_icon} {domain}{Style.RESET_ALL}")
                        if args.verbose:
                            snitch.display_robots_result(result, verbose=False)
                    except Exception as e:
                        print(f"{Fore.RED}❌ {domain}: {e}{Style.RESET_ALL}")
            
            # Show summary
            print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}📊 ROBOTS.TXT FETCH SUMMARY{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
            print(f"{Fore.WHITE}Total Domains: {len(domains)}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}Successful: {snitch.stats['success']}{Style.RESET_ALL}")
            print(f"{Fore.RED}Failed: {snitch.stats['failed']}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}\n⚠️  Operation interrupted by user.{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}")
        sys.exit(1)
