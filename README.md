# VulnScan Lite

Passive, non-destructive web security scanner built with an asynchronous distributed backend (**FastAPI**, **Celery**, **Redis/Memurai**) and a **React (Vite)** dashboard.

> **Disclaimer:** Only scan websites you own or have explicit permission to test. This tool performs passive analysis only.

## Architecture
- **Frontend:** React + Vite (`frontend/`) — warm cream/sage/green UI with SVG score gauge, grade calculation, remediation snippets, print/PDF export, and scan history sidebar. Proxies `/scans` requests to FastAPI on port `8000`.
- **API:** FastAPI (`api/app.py`) — validates target URLs (including SSRF protection), dispatches scan jobs to Celery, and serves job status/results via polling.
- **Task Queue & Broker:** Celery (`api/celery_app.py`) + Redis (or **Memurai** on Windows) — executes vulnerability scans asynchronously and stores task state/results.

## Prerequisites
- Python 3.10+
- Node.js (LTS) & npm
- Redis (or **Memurai Developer** on Windows)

## Installation

1. **Backend dependencies** (from the project root):
   ```powershell
   py -m pip install -r requirements.txt