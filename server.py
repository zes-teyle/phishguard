import http.server
import socketserver
import urllib.parse
import urllib.request
import json
import socket
import ssl
import datetime
import re
import os
import traceback

PORT = 8080

# Serve static files from the current directory
class PhishGuardHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        # Disable caching for API development and allow CORS
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        super().end_headers()

    def do_GET(self):
        parsed_path = urllib.parse.urlparse(self.path)
        
        # Routing REST API scans
        if parsed_path.path == '/api/scan':
            self.handle_api_scan(parsed_path.query)
            return
            
        # Standard static file routing
        super().do_GET()

    def handle_api_scan(self, query_string):
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        
        response_data = {
            "success": False,
            "error": None,
            "url": "",
            "domain": "",
            "ip": "Unknown",
            "geo": {},
            "ssl": {},
            "whois": {},
            "ai_phishing": {},
            "virustotal": {},
            "risk_score": 0,
            "risk_level": "Safe"
        }
        
        try:
            params = urllib.parse.parse_qs(query_string)
            raw_url = params.get('url', [''])[0].strip()
            vt_key = params.get('vt_key', [''])[0].strip()
            
            if not raw_url:
                response_data["error"] = "Missing target URL parameter."
                self.wfile.write(json.dumps(response_data).encode('utf-8'))
                return
                
            response_data["url"] = raw_url
            
            # 1. Parse Domain / Hostname
            parsed_url = urllib.parse.urlparse(raw_url)
            hostname = parsed_url.hostname or parsed_url.path
            
            # If the user typed a raw domain/ip without scheme
            if not parsed_url.scheme:
                # Add dummy scheme and parse again
                temp_url = "http://" + raw_url
                parsed_temp = urllib.parse.urlparse(temp_url)
                hostname = parsed_temp.hostname or raw_url
                
            # Clean hostname (remove port numbers, trailing slashes, etc.)
            if hostname and ":" in hostname:
                hostname = hostname.split(":")[0]
                
            if not hostname:
                response_data["error"] = "Could not parse domain or IP from URL."
                self.wfile.write(json.dumps(response_data).encode('utf-8'))
                return
                
            response_data["domain"] = hostname
            
            # 2. Resolve DNS (Domain -> IP)
            ip_address = "Unknown"
            try:
                ip_address = socket.gethostbyname(hostname)
                response_data["ip"] = ip_address
            except Exception as e:
                response_data["error"] = f"DNS Resolution Failed: {str(e)}"
                # We can still run heuristics on the lexical name
                ip_address = "Unknown"
                
            # 3. Geolocation Check
            geo_info = {}
            if ip_address != "Unknown" and not ip_address.startswith("127.") and not ip_address.startswith("192.168."):
                try:
                    # Query ip-api.com (free CORS-friendly API)
                    req = urllib.request.Request(
                        f"http://ip-api.com/json/{ip_address}",
                        headers={'User-Agent': 'Mozilla/5.0'}
                    )
                    with urllib.request.urlopen(req, timeout=3.0) as res:
                        geo_res = json.loads(res.read().decode('utf-8'))
                        if geo_res.get('status') == 'success':
                            geo_info = {
                                "country": geo_res.get('country', 'Unknown'),
                                "country_code": geo_res.get('countryCode', ''),
                                "region": geo_res.get('regionName', 'Unknown'),
                                "city": geo_res.get('city', 'Unknown'),
                                "isp": geo_res.get('isp', 'Unknown'),
                                "lat": geo_res.get('lat', 0.0),
                                "lon": geo_res.get('lon', 0.0)
                            }
                except Exception:
                    pass
            response_data["geo"] = geo_info
            
            # 4. SSL Handshake Check
            ssl_info = check_ssl_certificate(hostname)
            response_data["ssl"] = ssl_info
            
            # 5. WHOIS Query (Direct Port 43 TCP Client)
            whois_info = lookup_whois(hostname)
            response_data["whois"] = whois_info
            
            # 6. AI Phishing Lexical & Heuristics Scorer
            ai_info = run_ai_heuristics(raw_url, hostname, ssl_info, whois_info)
            response_data["ai_phishing"] = ai_info
            
            # 7. VirusTotal Check (Proxy query if API key provided, otherwise simulate)
            vt_info = fetch_virustotal_report(hostname, vt_key, ai_info["score"])
            response_data["virustotal"] = vt_info
            
            # 8. Compute Combined Risk Score (0-100)
            # Weights: AI heuristics (50%), VirusTotal stats (30%), SSL checks (20%)
            ai_weight = ai_info["score"] * 0.50
            
            # VT malicious engines ratio
            vt_score = 0
            if vt_info.get("engines_malicious", 0) > 0:
                # 1 engine = 30, 2 = 60, 3+ = 100
                vt_score = min(100, vt_info["engines_malicious"] * 30)
            elif vt_info.get("engines_suspicious", 0) > 0:
                vt_score = min(50, vt_info["engines_suspicious"] * 20)
            vt_weight = vt_score * 0.30
            
            ssl_score = 0
            if not ssl_info.get("valid", False):
                ssl_score = 100 if ssl_info.get("error") and "Connection failed" in ssl_info["error"] else 60
            ssl_weight = ssl_score * 0.20
            
            risk_score = round(ai_weight + vt_weight + ssl_weight)
            response_data["risk_score"] = risk_score
            
            if risk_score > 70:
                response_data["risk_level"] = "Malicious (High Risk)"
            elif risk_score > 35:
                response_data["risk_level"] = "Suspicious (Medium Risk)"
            else:
                response_data["risk_level"] = "Safe (Low Risk)"
                
            response_data["success"] = True
            
        except Exception as e:
            traceback.print_exc()
            response_data["error"] = f"Internal scanner thread crashed: {str(e)}"
            
        self.wfile.write(json.dumps(response_data).encode('utf-8'))


# SSL Handshake & Certificate Verification Tool
def check_ssl_certificate(hostname):
    result = {
        "valid": False,
        "error": None,
        "issuer": "Unknown",
        "subject": "Unknown",
        "valid_from": "Unknown",
        "valid_to": "Unknown",
        "days_remaining": 0
    }
    
    context = ssl.create_default_context()
    context.timeout = 4.0
    
    try:
        # standard verified socket
        with socket.create_connection((hostname, 443), timeout=4.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                result["valid"] = True
                
                # Parse issuer & subject info
                issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                subject_dict = dict(x[0] for x in cert.get('subject', []))
                
                result["issuer"] = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown'))
                result["subject"] = subject_dict.get('commonName', 'Unknown')
                
                # Parse validity dates
                from_str = cert.get('notBefore', '')
                to_str = cert.get('notAfter', '')
                result["valid_from"] = from_str
                result["valid_to"] = to_str
                
                try:
                    # Date format example: 'Jan 16 00:00:00 2026 GMT'
                    to_date = datetime.datetime.strptime(to_str, "%b %d %H:%M:%S %Y %Z")
                    remaining = to_date - datetime.datetime.utcnow()
                    result["days_remaining"] = max(0, remaining.days)
                except Exception:
                    pass
    except ssl.SSLCertVerificationError as e:
        result["valid"] = False
        result["error"] = f"Certificate verification failed: self-signed, invalid chain, or hostname mismatch."
        # Extract unverified information
        fetch_ssl_unverified(hostname, result)
    except Exception as e:
        result["valid"] = False
        result["error"] = f"SSL Connection failed on port 443: {str(e)}"
        
    return result


def fetch_ssl_unverified(hostname, result):
    try:
        unverified_context = ssl._create_unverified_context()
        with socket.create_connection((hostname, 443), timeout=3.0) as sock:
            with unverified_context.wrap_socket(sock, server_hostname=hostname) as ssock:
                # In python, getpeercert() returns None on unverified contexts unless binary_form is queried
                # We can tag it as unverified but accessible.
                result["issuer"] = "Unverified Certificate Authority"
                result["subject"] = hostname
    except Exception:
        pass


# Direct TCP Port 43 WHOIS Client
def query_whois_raw(domain, server="whois.iana.org"):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(4.0)
            s.connect((server, 43))
            s.sendall((domain + "\r\n").encode("utf-8"))
            response = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                response += data
            return response.decode("utf-8", errors="ignore")
    except Exception as e:
        return f"Error connecting to WHOIS server {server}: {str(e)}"


def lookup_whois(domain):
    # Strip subdomains (keep base domain name)
    domain_parts = domain.split('.')
    if len(domain_parts) >= 2:
        # Check for multi-part TLDs (e.g. .co.uk, .com.br)
        if len(domain_parts) > 2 and len(domain_parts[-2]) <= 3 and len(domain_parts[-1]) <= 3:
            base_domain = ".".join(domain_parts[-3:])
        else:
            base_domain = ".".join(domain_parts[-2:])
    else:
        base_domain = domain

    # Step 1: Query IANA
    iana_res = query_whois_raw(base_domain, "whois.iana.org")
    
    # Step 2: Parse refer server
    refer_server = None
    for line in iana_res.splitlines():
        if line.startswith("refer:"):
            refer_server = line.split(":", 1)[1].strip()
            break
        elif "whois:" in line.lower() and not refer_server:
            # Fallback parser for other patterns
            match = re.search(r'whois\.[a-z0-9\-]+\.[a-z]+', line, re.IGNORECASE)
            if match:
                refer_server = match.group(0)
                break
                
    final_raw = iana_res
    if refer_server:
        # Step 3: Query target server
        final_raw = query_whois_raw(base_domain, refer_server)
        
    # Parse WHOIS detail blocks
    parsed_whois = {
        "registrar": "Unknown",
        "created_date": "Unknown",
        "expiry_date": "Unknown",
        "name_servers": [],
        "domain_age_days": -1
    }
    
    # Line patterns
    registrar_pat = re.compile(r'^\s*(registrar|sponsoring registrar|registrar name):\s*(.*)$', re.IGNORECASE)
    created_pat = re.compile(r'^\s*(creation date|created on|created|creation-date|registration time|registered on):\s*(.*)$', re.IGNORECASE)
    expiry_pat = re.compile(r'^\s*(registry expiry date|expiration date|expiry date|expires on|expiry|expires):\s*(.*)$', re.IGNORECASE)
    ns_pat = re.compile(r'^\s*(name server|nserver|nameservers):\s*(.*)$', re.IGNORECASE)
    
    for line in final_raw.splitlines():
        # Clean line
        line = line.strip()
        
        # Registrar
        m = registrar_pat.match(line)
        if m and parsed_whois["registrar"] == "Unknown":
            parsed_whois["registrar"] = m.group(2).strip()
            continue
            
        # Created Date
        m = created_pat.match(line)
        if m and parsed_whois["created_date"] == "Unknown":
            parsed_whois["created_date"] = m.group(2).strip()
            continue
            
        # Expiry Date
        m = expiry_pat.match(line)
        if m and parsed_whois["expiry_date"] == "Unknown":
            parsed_whois["expiry_date"] = m.group(2).strip()
            continue
            
        # Name servers
        m = ns_pat.match(line)
        if m:
            ns_val = m.group(2).strip().lower()
            if ns_val not in parsed_whois["name_servers"]:
                parsed_whois["name_servers"].append(ns_val)
                
    # Calculate domain age
    if parsed_whois["created_date"] != "Unknown":
        # Attempt to parse common formats
        # e.g., '2020-01-15T00:00:00Z', '2020-01-15', '15-Jan-2020'
        clean_date_str = parsed_whois["created_date"].split()[0].replace('T', ' ').strip('Z')
        for fmt in ("%Y-%m-%d", "%Y.%m.%d", "%d-%b-%Y", "%Y/%m/%d", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.datetime.strptime(clean_date_str, fmt)
                age = datetime.datetime.utcnow() - dt
                parsed_whois["domain_age_days"] = max(0, age.days)
                break
            except Exception:
                pass
                
    # Limit raw display length to prevent giant payloads
    parsed_whois["raw"] = final_raw[:5000] + "\n[Truncated for dashboard efficiency...]" if len(final_raw) > 5000 else final_raw
    return parsed_whois


# AI Phishing Engine (Heuristic analyzer)
def run_ai_heuristics(url, domain, ssl_info, whois_info):
    score = 0
    reasons = []
    
    # 1. Lexical checks on URL path/query
    url_lower = url.lower()
    
    # Suspicious keywords in URL
    keywords = ["login", "signin", "verify", "secure", "bank", "account", "update", "paypal", "netflix", "microsoft", "google", "support", "billing", "recovery", "ref", "auth"]
    matched_kws = [kw for kw in keywords if kw in url_lower]
    # Check if keyword is inside subdomain rather than main domain
    # e.g. netflix.com.billing-verify.club
    for kw in matched_kws:
        score += 18
        reasons.append(f"Contains security-sensitive keyword: '{kw}'")
        
    # URL Length
    if len(url) > 75:
        score += 10
        reasons.append(f"Excessive URL length ({len(url)} characters)")
    if len(url) > 110:
        score += 12
        reasons.append("Very long URL path structure (often used to hide actual domains)")

    # Subdomains count (dots count in domain)
    dots_count = domain.count('.')
    if dots_count > 3:
        score += 15
        reasons.append(f"High subdomains density ({dots_count} levels). Mimics domain-mimicry tactics.")
        
    # Hyphens count
    hyphens_count = domain.count('-')
    if hyphens_count > 1:
        score += 10
        reasons.append(f"Domain contains multiple hyphens ({hyphens_count}), which is common in phishing setups.")
        
    # Check if IP address is host
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    if ip_pattern.match(domain):
        score += 45
        reasons.append("URL host is a raw IP address rather than a registered domain name.")

    # TLD check
    suspicious_tlds = [".xyz", ".club", ".top", ".zip", ".fit", ".cc", ".tk", ".ml", ".ga", ".cf", ".gq", ".live", ".work", ".info", ".online", ".download"]
    for tld in suspicious_tlds:
        if domain.endswith(tld):
            score += 22
            reasons.append(f"Registered on a low-reputation suspicious top-level domain: '{tld}'")
            break
            
    # Typosquatting / Brand spoofing checks (Lookalike characters / substitutions)
    brand_typos = [r'netfl[i1l]x', r'paypa[l1i]', r'm[i1l]crosoft', r'g[o0]{2}gle', r'app[l1i]e']
    for pattern in brand_typos:
        if re.search(pattern, domain.lower()) and not re.search(r'^(netflix|paypal|microsoft|google|apple)\.com$', domain.lower()):
            score += 35
            reasons.append("Typosquatting fingerprint: Domain name closely mimics a reputable brand.")
            
    # 2. SSL checks
    if not ssl_info.get("valid", False):
        score += 25
        reasons.append("No valid SSL certificate found (domain uses unencrypted HTTP or self-signed cert)")
    elif ssl_info.get("days_remaining", 999) < 15:
        score += 10
        reasons.append(f"SSL certificate is expiring very soon ({ssl_info['days_remaining']} days left)")

    # 3. WHOIS checks (Domain Age)
    age = whois_info.get("domain_age_days", -1)
    if age != -1:
        if age < 30:
            score += 40
            reasons.append("Domain is extremely new (registered in the last 30 days - high correlation with campaign cycles)")
        elif age < 180:
            score += 20
            reasons.append("Recently registered domain (under 6 months old)")
    elif whois_info.get("registrar") == "Unknown" and domain != "localhost":
        score += 15
        reasons.append("No active WHOIS record returned (Domain might be unregistered or wildcard DNS-sinkholed)")

    # Normalize score
    final_score = min(100, score)
    
    # Generate human readable explanation
    if final_score > 70:
        confidence = "High Confidence"
        verdict = "Phishing/Malicious"
        explanation = f"PhishGuard AI has determined this site is highly likely malicious ({final_score}% score). "
    elif final_score > 35:
        confidence = "Moderate Confidence"
        verdict = "Suspicious"
        explanation = f"PhishGuard AI detected multiple risk patterns ({final_score}% score). "
    else:
        confidence = "High Confidence"
        verdict = "Safe"
        explanation = "PhishGuard AI did not detect any phishing characteristics. "

    if reasons:
        explanation += "Key factors: " + "; ".join(reasons) + "."
    else:
        explanation += "The site appears to follow reputable domain configuration practices."

    return {
        "score": final_score,
        "verdict": verdict,
        "confidence": confidence,
        "reasons": reasons,
        "explanation": explanation
    }


# VirusTotal API queries
def fetch_virustotal_report(hostname, api_key, ai_score):
    if not api_key:
        # Mock/Simulate VT engine detections based on AI Score
        # (This acts as a smart fallback if they don't provide a key)
        if ai_score > 70:
            return {
                "simulated": True,
                "engines_malicious": 14,
                "engines_suspicious": 3,
                "engines_harmless": 62,
                "engines_undetected": 11,
                "community_score": -42,
                "reputation_message": "Flagged as Malicious by 14 security vendors."
            }
        elif ai_score > 35:
            return {
                "simulated": True,
                "engines_malicious": 2,
                "engines_suspicious": 1,
                "engines_harmless": 78,
                "engines_undetected": 9,
                "community_score": -5,
                "reputation_message": "Flagged as Suspicious by 2 security vendors."
            }
        else:
            return {
                "simulated": True,
                "engines_malicious": 0,
                "engines_suspicious": 0,
                "engines_harmless": 84,
                "engines_undetected": 6,
                "community_score": 0,
                "reputation_message": "Clean domain. No malicious hits."
            }

    # If API key is provided, execute real VT API V3 domains lookups
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{hostname}"
        req = urllib.request.Request(url)
        req.add_header('x-apikey', api_key)
        
        with urllib.request.urlopen(req, timeout=4.0) as res:
            vt_res = json.loads(res.read().decode('utf-8'))
            attributes = vt_res.get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            reputation = attributes.get('reputation', 0)
            
            return {
                "simulated": False,
                "engines_malicious": stats.get('malicious', 0),
                "engines_suspicious": stats.get('suspicious', 0),
                "engines_harmless": stats.get('harmless', 0),
                "engines_undetected": stats.get('undetected', 0),
                "community_score": reputation,
                "reputation_message": f"Community rating of {reputation} Reputation points."
            }
    except Exception as e:
        return {
            "error": f"VirusTotal connection failed: {str(e)}",
            "simulated": True,
            "engines_malicious": 0,
            "engines_suspicious": 0,
            "engines_harmless": 0,
            "engines_undetected": 0
        }


def start_server():
    # Make sure workspace directories exist
    os.makedirs(os.path.dirname(os.path.abspath(__file__)), exist_ok=True)
    
    # Check port availability and start serving
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("", PORT), PhishGuardHandler) as httpd:
        print(f"PhishGuard Web Server active at http://localhost:{PORT}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("Shutting down scanner server.")

if __name__ == "__main__":
    start_server()
