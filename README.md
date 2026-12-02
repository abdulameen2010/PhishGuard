# PhishGuard

PhishGuard is a browser-based phishing email analysis project.

## Features

- Sender and Reply-To comparison
- Suspicious wording detection
- URL inspection
- URL shortener detection
- HTTP link detection
- IP-address URL detection
- Punycode detection
- SPF, DKIM and DMARC header interpretation
- Risk scoring
- Security verdicts
- Downloadable analysis reports

## Technologies

- HTML
- CSS
- JavaScript
- Python

## Project Structure

PhishGuard/
├── index.html
├── style.css
├── analyzer.js
├── analyzer.py
└── README.md

## Running the Website

Open index.html in your browser.

For public hosting, upload the project to GitHub and enable GitHub Pages.

## Running the Python Analyzer

Install Python 3.

Open a terminal in the project folder and run:

python analyzer.py

The Python analyzer runs locally as a testing/reference tool.
It is not executed by GitHub Pages.

## Important

PhishGuard uses heuristic checks. It does not independently
verify email authentication headers or guarantee that a message
is safe or malicious.
