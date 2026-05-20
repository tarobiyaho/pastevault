# 📋 PasteVault

Private pastebin alternative with syntax highlighting, password protection, and burn-after-reading.

## Features

- Syntax highlighting (20+ languages via highlight.js)
- Password-protected pastes
- Expiring pastes (1h/24h/7d/30d)
- Burn-after-reading mode
- Raw content endpoint (`/raw/{id}`)
- Copy-to-clipboard
- Dark theme UI

## Quick Start

```bash
pip install -r requirements.txt
python main.py
# → http://localhost:8011
```

## Stack

Python 3.10+, FastAPI, SQLite, highlight.js, vanilla HTML/CSS/JS
