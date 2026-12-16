# SignalTrace

## Run on Mac

Install Python, Node.js with npm, PostgreSQL 16 and Ollama. Open Ollama.
In Terminal, change to this folder and run the following once.

    cd ~/Downloads/SignalTrace
    cp .env.example .env
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    npm --prefix frontend ci
    npm --prefix frontend run build
    ollama pull qwen2.5:3b

Stop the original showcase before starting this separate copy. Both use the same local ports. Start this copy from the project folder.

    .venv/bin/python start_showcase.py

Open http://127.0.0.1:5000 and create a new local account. This copy has its own empty database. Keep Terminal open and press Control+C to stop. Rebuild after editing React.

## Source map

- frontend/src contains the dashboard and styles. frontend/public contains browser assets. frontend/web contains the download page and receives the React build.
- backend contains Flask routes, email parsing, AI, scoring, forensic explanations, PDF generation and sample generation.
- database contains PostgreSQL schema and storage code.
- extension contains the Chrome extension. Load this folder unpacked in Developer mode and connect with a key from Downloads.
- start_showcase.py starts the local services. requirements.txt lists Python packages. .env.example is a configuration template.

Keep .env and data/ private. Use the original installation for existing investigations.
