```python
#!/usr/bin/env python3

import os
import json
import ssl
import socket
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import requests
import whois
import dns.resolver

from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

BANNER = r"""
 ██████╗ ███████╗██╗███╗   ██╗████████╗
██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝
██║   ██║███████╗██║██╔██╗ ██║   ██║
██║   ██║╚════██║██║██║╚██╗██║   ██║
╚██████╔╝███████║██║██║ ╚████║   ██║
 ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝

      OSINT-RAJ Defensive Audit Edition
"""

def create_workspace(target):
    home = os.path.expanduser("~")

    base_dir = os.path.join(home, "OSINT_RAJ")
    reports_dir = os.path.join(base_dir, "Reports")
    logs_dir = os.path.join(base_dir, "Logs")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    target_dir = os.path.join(
        reports_dir,
        f"{target}_{timestamp}"
    )

    os.makedirs(target_dir, exist_ok=True)
    os.makedirs(logs_dir, exist_ok=True)

    return {
        "base": base_dir,
        "reports": reports_dir,
        "logs": logs_dir,
        "target": target_dir
    }

def setup_logging(workspace):

    logfile = os.path.join(
        workspace["logs"],
        "osint_raj.log"
    )

    logging.basicConfig(
        filename=logfile,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s"
    )

    return logfile


class OSINTRAJ:

    def __init__(self, target):

        self.target = target
        self.workspace = create_workspace(target)

        self.results = {
            "target": target,
            "scan_time": str(datetime.now()),
            "title": "",
            "whois": {},
            "dns": {},
            "ssl": {},
            "headers": {},
            "security_headers": {},
            "robots_txt": "",
            "sitemap": ""
        }

    def whois_lookup(self):

        try:
            w = whois.whois(self.target)

            self.results["whois"] = {
                "registrar": str(w.registrar),
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "emails": str(w.emails),
                "name_servers": str(w.name_servers)
            }

        except Exception as e:
            self.results["whois"] = {
                "error": str(e)
            }

    def dns_lookup(self):

        data = {}

        for record in ["A", "AAAA", "MX", "NS", "TXT"]:

            try:
                answers = dns.resolver.resolve(
                    self.target,
                    record
                )

                data[record] = [
                    str(a) for a in answers
                ]

            except Exception:
                data[record] = []

        self.results["dns"] = data

    def ssl_info(self):

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (self.target, 443),
                timeout=5
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=self.target
                ) as ssock:

                    cert = ssock.getpeercert()

            self.results["ssl"] = {
                "subject": str(cert.get("subject")),
                "issuer": str(cert.get("issuer")),
                "expires": str(cert.get("notAfter"))
            }

        except Exception as e:

            self.results["ssl"] = {
                "error": str(e)
            }

    def headers_check(self):

        try:

            r = requests.get(
                f"https://{self.target}",
                timeout=10,
                allow_redirects=True
            )

            self.results["headers"] = dict(r.headers)

            security_headers = [
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Referrer-Policy",
                "Permissions-Policy"
            ]

            audit = {}

            for header in security_headers:

                audit[header] = (
                    "Present"
                    if header in r.headers
                    else "Missing"
                )

            self.results["security_headers"] = audit

        except Exception as e:

            self.results["headers"] = {
                "error": str(e)
            }

    def robots_check(self):

        try:

            r = requests.get(
                f"https://{self.target}/robots.txt",
                timeout=5
            )

            if r.status_code == 200:
                self.results["robots_txt"] = r.text[:5000]

        except Exception:
            pass

    def sitemap_check(self):

        try:

            r = requests.get(
                f"https://{self.target}/sitemap.xml",
                timeout=5
            )

            if r.status_code == 200:
                self.results["sitemap"] = r.text[:5000]

        except Exception:
            pass

    def title_check(self):

        try:

            r = requests.get(
                f"https://{self.target}",
                timeout=10
            )

            soup = BeautifulSoup(
                r.text,
                "html.parser"
            )

            if soup.title:
                self.results["title"] = (
                    soup.title.text.strip()
                )
            else:
                self.results["title"] = "No title"

        except Exception as e:

            self.results["title"] = str(e)

    def run(self):

        modules = [
            self.whois_lookup,
            self.dns_lookup,
            self.ssl_info,
            self.headers_check,
            self.robots_check,
            self.sitemap_check,
            self.title_check
        ]

        with ThreadPoolExecutor(
            max_workers=7
        ) as executor:

            executor.map(
                lambda f: f(),
                modules
            )

    def save_json(self):

        file_path = os.path.join(
            self.workspace["target"],
            "report.json"
        )

        with open(
            file_path,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                self.results,
                f,
                indent=4
            )

        return file_path

    def save_html(self):

        file_path = os.path.join(
            self.workspace["target"],
            "report.html"
        )

        html = f"""
<html>
<head>
<title>OSINT-RAJ Report</title>
<style>
body {{
font-family: Arial;
background:#f4f4f4;
margin:40px;
}}
pre {{
background:white;
padding:20px;
border-radius:10px;
overflow:auto;
}}
</style>
</head>
<body>
<h1>OSINT-RAJ Defensive Audit Report</h1>
<h3>Target: {self.target}</h3>
<h4>Generated: {datetime.now()}</h4>
<pre>{json.dumps(self.results, indent=4)}</pre>
</body>
</html>
"""

        with open(
            file_path,
            "w",
            encoding="utf-8"
        ) as f:

            f.write(html)

        return file_path

    def show_summary(self):

        table = Table(
            title="OSINT-RAJ Summary"
        )

        table.add_column("Module")
        table.add_column("Status")

        for key in self.results.keys():
            table.add_row(
                key,
                "Completed"
            )

        console.print(table)


def main():

    console.print(
        Panel.fit(
            BANNER,
            title="OSINT-RAJ"
        )
    )

    target = input(
        "\nEnter domain: "
    ).strip()

    audit = OSINTRAJ(target)

    logfile = setup_logging(
        audit.workspace
    )

    logging.info(
        f"Starting audit: {target}"
    )

    console.print(
        "\n[cyan]Running audit...[/cyan]"
    )

    audit.run()

    json_report = audit.save_json()
    html_report = audit.save_html()

    logging.info(
        f"JSON saved: {json_report}"
    )

    logging.info(
        f"HTML saved: {html_report}"
    )

    audit.show_summary()

    console.print(
        f"\n[green]JSON Report:[/green] {json_report}"
    )

    console.print(
        f"[green]HTML Report:[/green] {html_report}"
    )

    console.print(
        f"[green]Log File:[/green] {logfile}"
    )

    console.print(
        f"\n[yellow]Workspace:[/yellow] {audit.workspace['base']}"
    )

if __name__ == "__main__":
    main()
```
