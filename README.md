Security Log Analyzer

Security Log Analyzer is a Python CLI application for analyzing authentication logs and detecting suspicious activity.

Features

- Analyze users activity
- Analyze IP statistics
- Detect bruteforce attacks
- Detect rapid attacks
- Severity classification system
- Search logs by username
- Search logs by IP address
- JSON report exporting
- Colorized terminal interface

Technologies

- Python 3
- JSON
- Colorama
- Datetime

Project Structure

analyzer/
│
├── main.py
├── analyzer.py
├── suspicious.py
├── utils.py
├── logs.json
├── write_json.json
└── venv/

Installation

Clone repository:

git clone https://github.com/YOUR_USERNAME/security-log-analyzer.git

Go to project directory:

cd security-log-analyzer

Create virtual environment:

python3 -m venv venv

Activate virtual environment:

Linux/macOS:

source venv/bin/activate

Install dependencies:

pip install colorama

Run application:

python3 main.py

Example Features

- Failed login detection
- Rapid attack detection
- Severity calculation
- User/IP investigation
- Security dashboard

Author

Made by FloopiLyte
