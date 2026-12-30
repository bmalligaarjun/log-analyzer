# Failed Login Log Analyzer

A Python script that reads SSH authentication logs and flags IP
addresses with 3 or more failed logins within 60 seconds.

## How to run
    python analyzer.py

Reads auth.log and saves results to report.csv.

## Limitations
Uses sample data, handles one log format, and assumes a fixed year.