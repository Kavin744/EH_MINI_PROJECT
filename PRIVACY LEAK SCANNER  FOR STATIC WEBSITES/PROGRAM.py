# Step 1: Import Required Libraries
import requests
from bs4 import BeautifulSoup
import re
import json
import sqlite3
from urllib.parse import urljoin, urlparse
from datetime import datetime

# Step 2: Initialize Database for Scan Logs
def initialize_database():
    conn = sqlite3.connect('privacy_scanner.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            url TEXT,
            pii_type TEXT,
            evidence TEXT,
            tracker_domain TEXT,
            category TEXT
        )
    ''')
    conn.commit()
    conn.close()

# Step 3: Define Regular Expressions for PII Detection
PII_PATTERNS = {
    "Email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "Phone": r"\+?\d[\d\s\-]{8,}\d",
    "API Key": r"AKIA[0-9A-Z]{16}",
    "Aadhaar": r"\d{4}\s\d{4}\s\d{4}",
}

# Step 4: Define Tracker Signature Database
TRACKERS = [
    {"domain": "google-analytics.com", "category": "Analytics"},
    {"domain": "facebook.net", "category": "Social Media"},
    {"domain": "doubleclick.net", "category": "Advertising"},
    {"domain": "twitter.com", "category": "Social Media"},
]

# Step 5: Function to Log Findings
def log_finding(url, pii_type=None, evidence=None, tracker_domain=None, category=None):
    conn = sqlite3.connect('privacy_scanner.db')
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO findings (timestamp, url, pii_type, evidence, tracker_domain, category)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (timestamp, url, pii_type, evidence, tracker_domain, category))
    conn.commit()
    conn.close()
    print(f"[{timestamp}] Logged finding at {url}")

# Step 6: PII Detection Function
def detect_pii(content, url):
    for pii_type, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in matches:
            log_finding(url, pii_type=pii_type, evidence=match)
            print(f"[+] Detected {pii_type}: {match} on {url}")

# Step 7: Tracker Detection Function
def detect_trackers(soup, url):
    for tag in soup.find_all(['script', 'iframe', 'img']):
        src = tag.get('src')
        if src:
            domain = urlparse(src).netloc
            for t in TRACKERS:
                if t['domain'] in domain:
                    log_finding(url, tracker_domain=domain, category=t['category'])
                    print(f"[!] Found Tracker: {domain} ({t['category']}) on {url}")

# Step 8: Web Crawler
def crawl_website(base_url, max_pages=20):
    visited = set()
    to_visit = [base_url]

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop(0)
        if url in visited:
            continue

        try:
            response = requests.get(url, timeout=8)
            if response.status_code != 200:
                continue

            visited.add(url)
            soup = BeautifulSoup(response.text, 'html.parser')

            detect_pii(response.text, url)
            detect_trackers(soup, url)

            for a in soup.find_all('a', href=True):
                next_link = urljoin(base_url, a['href'])
                if urlparse(next_link).netloc == urlparse(base_url).netloc:
                    to_visit.append(next_link)

        except Exception as e:
            print(f"[Error] Failed to fetch {url}: {e}")

# Step 9: Generate Report
def generate_report():
    conn = sqlite3.connect('privacy_scanner.db')
    cursor = conn.cursor()

    cursor.execute('SELECT pii_type, COUNT(*) FROM findings WHERE pii_type IS NOT NULL GROUP BY pii_type')
    pii_summary = cursor.fetchall()

    cursor.execute('SELECT category, COUNT(*) FROM findings WHERE tracker_domain IS NOT NULL GROUP BY category')
    tracker_summary = cursor.fetchall()

    conn.close()

    print("\n" + "="*60)
    print("PRIVACY LEAK SCANNER REPORT")
    print("="*60)

    print("\nDetected PII Summary:")
    for pii_type, count in pii_summary:
        print(f"  {pii_type}: {count}")

    print("\nDetected Third-Party Trackers:")
    for category, count in tracker_summary:
        print(f"  {category}: {count}")

    print("="*60 + "\n")

# Step 10: Main Execution
if __name__ == "__main__":
    print("[*] Initializing Privacy Leak Scanner...")
    initialize_database()
    target = input("Enter website URL to scan: ")
    crawl_website(target)
    generate_report()
