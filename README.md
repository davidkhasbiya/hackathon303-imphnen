# Hackathon 303 OSINT Starter

A local Python starter for passive, public-source research. It validates the Netlas API key using the Netlas profile endpoint and provides a SQLite FIFO queue with deduplication by registered domain.

## 1. Requirements

- Windows 10/11
- Python 3.11 or newer recommended
- PowerShell

## 2. Setup (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
```

Put your Netlas key after `NETLAS_API_KEY=` in `.env`. Do not paste the key into chat, source files, or GitHub.

## 3. Validate Netlas key

```powershell
python -m src.main check-netlas
```

This calls only `GET https://app.netlas.io/api/users/current/`. It does not search for domains or scan target systems. Netlas documents this endpoint as a way to validate a key without consuming request allowance or Search Coin balance.

## 4. Add known public-source candidates to FIFO

```powershell
python -m src.main add "https://www.example.com/some-page" --source "public-index" --source-url "https://source.example/record/123" --notes "Record observed in public index; not yet verified"
python -m src.main add "https://example.com/another-page" --source "second-source"
python -m src.main list
```

The two URLs above normalize to the same registered domain, so there will be one queue item and multiple source observations. `example.com` is a documentation example, not an investigation target.

## 5. Run tests

```powershell
pytest -q
```

## Notes

- The current starter does not perform bulk discovery, create scans, crawl websites, or test vulnerabilities.
- Candidate labels are not findings. Verify claims manually against trustworthy public evidence.
- Follow each provider's API terms, access limits, and the competition handbook.
- Keep `.env`, local database files, and evidence exports private unless they are deliberately reviewed for submission.
