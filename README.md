# Backend

## Requirements

- Node.js and npm
- Python available as `python` on `PATH`
- Python package `requests`
- Ollama running locally with the `deepseek-r1:1.5b` model

## First-time setup

From the repository root, in PowerShell:

```powershell
cd backend
npm install
python -m pip install requests
ollama pull deepseek-r1:1.5b
```

Make sure Ollama is running before using inference. If it is not already running as a background service, start it in a separate terminal with `ollama serve`.

## Start the backend

In the `backend` directory:

```powershell
node index.js
```

The API listens at `http://localhost:3001`. Leave this terminal running. The server scans `backend/uploads` for new folders containing `conn.log` every five seconds and writes alert history to `backend/output/llm_infer.log`.

## Related

See the [frontend README](../frontend/README.md) for running the dashboard.
