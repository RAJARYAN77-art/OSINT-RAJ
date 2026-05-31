# OSINT-RAJ

A defensive OSINT and security auditing framework for asset inventory, domain intelligence, and security assessment.

---

## Features

### Domain Intelligence

* WHOIS Information Lookup
* Domain Registration Details
* Registrar Information
* Creation & Expiration Dates

### DNS Analysis

* A Records
* AAAA Records
* MX Records
* NS Records
* TXT Records

### SSL/TLS Analysis

* Certificate Subject
* Certificate Issuer
* Certificate Expiration

### Website Security Audit

* HTTP Header Collection
* Security Header Validation
* robots.txt Discovery
* sitemap.xml Discovery
* Website Title Extraction

### Reporting

* JSON Reports
* HTML Reports
* Audit Logs
* Timestamped Result Storage

### Performance

* Parallel Module Execution
* Organized Workspace
* Automatic Report Management

---

# Installation

## Clone Repository

```bash
git clone https://github.com/RAJARYAN77-art/OSINT-RAJ.git

cd OSINT-RAJ
```

## Install Python

### Debian / Ubuntu / Kali

```bash
sudo apt update

sudo apt install python3 python3-pip -y
```

## Install Dependencies

```bash
pip install requests rich python-whois dnspython beautifulsoup4
```

---

# Usage

Run the tool:

```bash
python3 osint-raj.py
```

Example:

```text
Enter domain: example.com
```

The tool automatically performs the audit and generates reports.

---

# Report Storage

Reports are automatically saved inside:

```text
~/OSINT_RAJ/
```

Directory structure:

```text
OSINT_RAJ/
│
├── Reports/
│   ├── example.com_20260531_143000/
│   │   ├── report.json
│   │   ├── report.html
│   │   └── screenshots/
│   │
│   └── another-domain/
│
└── Logs/
    └── osint_raj.log
```

---

# Report Types

## JSON Report

Machine-readable output.

```json
{
  "target": "example.com",
  "dns": {},
  "ssl": {}
}
```

## HTML Report

Human-readable report viewable in any browser.

Open:

```bash
firefox report.html
```

or

```bash
google-chrome report.html
```

---

# Create Global Command

Run the tool from anywhere using:

```bash
osint
```

instead of:

```bash
python3 osint_raj.py
```

## Step 1

Move the script:

```bash
sudo cp osint_raj.py /usr/local/bin/osint
```

## Step 2

Make executable:

```bash
sudo chmod +x /usr/local/bin/osint
```

## Step 3

Verify installation:

```bash
which osint
```

Output:

```bash
/usr/local/bin/osint
```

## Step 4

Run

```bash
osint
```

---

# Adding New Modules

Example module:

```python
def custom_module(self):

    try:
        result = "example data"

        self.results["custom_module"] = result

    except Exception as e:
        self.results["custom_module"] = str(e)
```

Add the module to the execution list:

```python
modules = [
    self.whois_lookup,
    self.dns_lookup,
    self.custom_module
]
```

The module will automatically run during scans.

---

# Module Template

```python
def module_name(self):

    try:

        data = {}

        # Your code

        self.results["module_name"] = data

    except Exception as e:

        self.results["module_name"] = {
            "error": str(e)
        }
```

---

# Updating Dependencies

```bash
pip install --upgrade requests
pip install --upgrade rich
pip install --upgrade python-whois
pip install --upgrade dnspython
pip install --upgrade beautifulsoup4
```

---

# Troubleshooting

## Permission Denied

```bash
chmod +x osint_raj.py
```

## Missing Package

```bash
pip install package_name
```

Example:

```bash
pip install requests
```

## DNS Resolution Issues

```bash
ping google.com
```

Verify internet connectivity before running scans.

---

# Legal Notice

Use this tool only on systems, domains, and assets that you own or are explicitly authorized to assess.

The author is not responsible for misuse of this software.

---

# Author

**Raj Aryan**

Cybersecurity Student

---

# Version

```text
OSINT-RAJ v1.0
```

---

# Roadmap

* PDF Reports
* Dashboard UI
* Plugin System
* Configuration Profiles
* Report Comparison
* Enhanced Security Auditing
* Export Options

---

## Support

If you find this project useful:

⭐ Star the repository

🍴 Fork the repository

🐛 Report bugs using GitHub Issues

🚀 Contribute improvements through Pull Requests
