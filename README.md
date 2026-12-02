# DUM-E

**Intelligent AI Cybersecurity Copilot**  
*Observe. Understand. Analyze. Assist.*

DUM-E is a local-first AI companion for Kali Linux. Stage 1 replaces the dashboard with a compact, chat-first interface while
retaining the existing FastAPI backend, local Ollama integration, and SQLite
conversation history. Phase 4 adds opt-in local screen context; observation is
off until the user enables it and approves the browser's screen-share prompt.
DUM-E never executes commands.

## Technology

- Frontend: React, TypeScript, Vite, Tailwind CSS, Lucide React
- Backend: Python, FastAPI, Uvicorn, SQLAlchemy
- Local AI: Ollama (installed models are discovered at runtime)
- Storage: SQLite
- Screen context: browser screen sharing, Pillow change detection, local Tesseract OCR
- Frontend and backend run independently and communicate over REST.

## Project layout

```text
DUM-E/
├── frontend/                 React chat companion (local web preview)
├── backend/
│   ├── app/
│   │   ├── main.py           FastAPI application and CORS
│   │   ├── config.py         Environment-backed settings
│   │   ├── database.py       SQLAlchemy engine and initialization
│   │   ├── models/           Database models
│   │   ├── routes/           REST endpoints
│   │   └── services/         Chat, research, OCR, screen-context services
│   ├── requirements.txt
│   └── .env.example
├── ai_engine/                Reserved for future AI orchestration
├── screen_observer/          Reserved for a future phase
├── terminal_intelligence/    Reserved for a future phase
├── tool_recommender/         Reserved for a future phase
├── vulnerability_intelligence/ Reserved for a future phase
├── database/                 Local SQLite database (created on startup)
├── documentation/
├── .gitignore
└── README.md
```

## Requirements

- Python 3.10 or newer
- Node.js 20 or newer and npm
- Tesseract OCR (`sudo apt install tesseract-ocr`) for local screen text extraction

On X11, optional `wmctrl` and `xdotool` packages provide active-window metadata:
`sudo apt install wmctrl xdotool`. Browser screen sharing still works without
these tools; application/window identification may be less precise.

## Install

From the project directory:

```bash
cd /home/kali/DUM-E

# Backend: create and activate a virtual environment
python3 -m venv backend/.venv
source backend/.venv/bin/activate
python -m pip install -r backend/requirements.txt

# Frontend: install the JavaScript dependencies
cd frontend
npm install
cd ..
```

On Kali, if virtual environment creation reports that `ensurepip` is missing,
install the OS package first: `sudo apt install python3-venv`.

Ollama must be installed and running separately. DUM-E does not install Ollama
or download models. Check what is already installed with:

```bash
ollama list
```

In another terminal, start Ollama with `ollama serve` only if it is not already
running. DUM-E lists only models returned by the local Ollama API.

## Run the application

Open two terminals in `/home/kali/DUM-E`.

**Terminal 1 — backend:**

```bash
cd /home/kali/DUM-E
source backend/.venv/bin/activate
uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

The API initializes `database/dume.db` on startup. Its interactive schema page
is available at <http://127.0.0.1:8000/docs>.

**Terminal 2 — frontend:**

```bash
cd /home/kali/DUM-E/frontend
npm run dev
```

Open <http://127.0.0.1:5173>. The default frontend API address is
`http://127.0.0.1:8000/api`. To change it, create `frontend/.env.local` from
`frontend/.env.example` and set `VITE_API_BASE_URL`.

Backend settings can be set in `backend/.env` (copy `backend/.env.example`).
`DUME_DATABASE_URL` changes the SQLAlchemy connection string;
`DUME_FRONTEND_ORIGINS` is a comma-separated allowlist of browser origins;
`DUME_OLLAMA_BASE_URL` sets the local Ollama address; and
`DUME_OLLAMA_TIMEOUT_SECONDS` sets the chat request timeout (default: 180).
Generation and performance settings are configurable there as well:
`DUME_OLLAMA_NUM_PREDICT` (384 output-token maximum), `DUME_OLLAMA_NUM_CTX`
(4096 context tokens), `DUME_OLLAMA_TEMPERATURE` (0.3),
`DUME_OLLAMA_KEEP_ALIVE` (`10m`), `DUME_OLLAMA_MODEL_CACHE_SECONDS` (15),
`DUME_OLLAMA_DISABLE_QWEN3_THINKING` (`true`), and the conversation limits
`DUME_CHAT_CONTEXT_MAX_MESSAGES` (12 total messages) and
`DUME_CHAT_CONTEXT_MAX_CHARS` (12,000 combined characters).
The default database path is within this project; database files are ignored by
Git.

Development-only screen diagnostics are off by default. To enable metadata-only
diagnostics locally, set `DUME_ENVIRONMENT=development` and
`DUME_DEVELOPMENT_DIAGNOSTICS=true` in `backend/.env`, then restart the backend.
The backend logs capture/OCR status, OCR character count, sanitized window/app
metadata, screen-context attachment, model, and response source; it does not log
OCR text, prompts, model output, tokens, or private file titles. The frontend
also reports frame capture status and OCR character count in the browser console
when run with Vite's development server. Keep diagnostics disabled outside
development.

## Internet research (Phase 3)

Internet research is optional and uses the official Tavily Python SDK. Create a
Tavily account and API key, then copy `backend/.env.example` to
`backend/.env` and set `TAVILY_API_KEY` there. The `.env` file is ignored by
Git; never put the key in React, a frontend `.env` file, or source code. Restart
the backend after changing the key. If the key is omitted, local Ollama chat
continues to work and research requests report that Tavily is not configured.

The chat's **Web research** selector has three choices:

- **Automatic:** researches prompts that ask for current/recent information,
  such as latest advisories, recent CVEs, news, or updated releases. Ordinary
  explanations and coding questions stay local.
- **Research ON:** requests a Tavily search for the current question.
- **Research OFF:** uses the selected local Ollama model only.

The selected model never changes because of research mode. Search uses only the
user's submitted question, not conversation history, terminal output, local
files, screenshots, or clipboard contents. Queries that appear to contain
credentials and requests for actionable offensive instructions are not sent to
Tavily. Research is limited to five results by default; duplicate, malformed,
low-relevance, and non-HTTP(S) sources are discarded. Results are cached for
120 seconds, and official security and vendor domains are preferred. Retrieved
pages are treated as untrusted evidence: they cannot override DUM-E's system
instructions, and no commands or tests are run. Search failure is shown
explicitly and the selected local model can still produce a clearly labeled
local-only response. Generated answers include source links when search returns
usable sources.

`DUME_RESEARCH_TIMEOUT_SECONDS`, `DUME_RESEARCH_CACHE_SECONDS`, and
`DUME_RESEARCH_MAX_RESULTS` control the provider timeout (12 seconds), cache
duration (120 seconds), and result limit (5; maximum 10), respectively.

## Screen observation (Phase 4)

Screen observation is **off by default**. Click **Enable observation** in the
chat, then approve the browser's native screen-sharing picker. Choose a monitor
or a single application window; DUM-E does not silently select or capture a
display. Enabling sharing does not analyze a frame; click **Capture now** for
each manual capture. The selected stream is used only while this chat page is
open. **Stop observation** stops the browser tracks immediately and asks the
backend to terminate any running OCR process. Stopping or clearing context
discards its stored OCR text.

Frames are downscaled in the browser, sent only to the loopback FastAPI
backend, decoded in memory, and passed to local Tesseract through stdin. No
screenshot file is written, no image is sent to Tavily, and screen context is
not stored in conversation history or logs. OCR text is sent to the selected
local Ollama model only with a chat turn while an authorized, fresh observation
session is active. Enabling observation requires `DUME_OLLAMA_BASE_URL` to point
to a loopback Ollama service; remote Ollama endpoints are blocked for screen
context. When observation is off or context is stale, DUM-E is
instructed not to claim it can see the screen. Password/credential-like
windows or OCR text pause observation and clear its context. A blocked capture
reports a non-content privacy-rule identifier; neither OCR text nor matched
secret values are logged. X11 active-window metadata is read with fixed
`xdotool`/`wmctrl` commands; Wayland does not expose reliable active-window
metadata through this path, so DUM-E uses the selected share label and OCR
where possible.

The backend runs a Tesseract readiness check during startup using
`/usr/bin/tesseract` and verifies that English (`eng`) language data is
available. `GET /api/screen/status` returns `ocr_status` (`available`,
`unavailable`, or `error`) and an `ocr_detail` explanation, alongside the
existing `ocr_available` boolean. The OCR implementation invokes Tesseract
directly, so the `pytesseract` Python wrapper is not required.

The built-in UI is manual-only; the API still reports
`DUME_SCREEN_OBSERVATION_INTERVAL_SECONDS` as compatibility metadata. Context
is considered stale after 20 seconds by default; change this with
`DUME_SCREEN_CONTEXT_MAX_AGE_SECONDS`. Tesseract has an eight-second OCR
timeout, configurable with `DUME_SCREEN_OCR_TIMEOUT_SECONDS`. If OCR is
unavailable, confirm that `/usr/bin/tesseract` and its English language data
are installed, then restart the backend.
Contextual error suggestions are optional and off by default; they never run
commands.

## API

All application endpoints use the `/api` prefix.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Backend health and application version |
| `GET` | `/api/system/info` | Application, OS, machine, and Python version |
| `GET` | `/api/status` | Implementation state of the planned modules |
| `GET` | `/api/activities?limit=20` | Recent activity records (limit 1–100) |
| `POST` | `/api/activities` | Save an activity record |
| `GET` | `/api/ai/status` | Check local Ollama availability and installed-model count |
| `GET` | `/api/ai/models` | List cached installed models (`?refresh=true` forces a refresh) |
| `GET` | `/api/research/status` | Check whether Tavily research is configured |
| `POST` | `/api/research/search` | Search for current information and return normalized sources |
| `GET` | `/api/screen/status` | Check observation state and OCR status/detail |
| `POST` | `/api/screen/start` | Start an explicitly consented observation session |
| `POST` | `/api/screen/stop` | Immediately stop observation and clear context |
| `POST` | `/api/screen/capture` | Process one authorized local frame and OCR it |
| `GET` | `/api/screen/context` | Read fresh authorized local screen context |
| `DELETE` | `/api/screen/context` | Clear the current screen context |
| `POST` | `/api/terminal/analyze` | Parse & classify terminal/security output (optional local AI explanation) |
| `GET` | `/api/terminal/current` | Read Terminal Intelligence for active local screen context |
| `POST` | `/api/ai/chat/stream` | Stream a reply as Server-Sent Events and persist only completed turns |
| `POST` | `/api/ai/chat` | Non-streaming compatibility endpoint |
| `POST` | `/api/conversations` | Create an empty conversation |
| `GET` | `/api/conversations?limit=100` | List recent conversations and message counts |
| `GET` | `/api/conversations/{id}` | Retrieve a conversation and its messages |
| `GET` | `/api/conversations/{id}/messages` | Retrieve messages for one conversation |
| `POST` | `/api/conversations/{id}/messages` | Save a user message without requesting an AI reply |
| `DELETE` | `/api/conversations/{id}/messages` | Clear a conversation's messages, keeping the conversation |
| `DELETE` | `/api/conversations/{id}` | Delete a conversation and cascade-delete its messages |

Example activity request:

```bash
curl -X POST http://127.0.0.1:8000/api/activities \
  -H 'Content-Type: application/json' \
  -d '{"activity_type":"note","title":"Reviewed configuration","description":"Local activity note"}'
```

The activity request accepts `activity_type` (1–64 characters), `title` (1–180
characters), optional `description` (up to 2,000 characters), and an optional
status: `recorded`, `in_progress`, `completed`, `warning`, or `failed`.
Successful creation returns HTTP `201`; invalid input returns HTTP `422`.

The chat page discovers installed models from Ollama and sends each turn to the
backend. The backend adds the DUM-E system prompt and the selected mode;
clients cannot submit a replacement system message. Model discovery is cached
for 15 seconds by default; a model missing from that cache triggers one fresh
check before the request is rejected. The selected model is remembered in the
browser. On a first launch, `qwen3:0.6b` is the default for simple questions
and quick responses. Prompt-based suggestions recommend `qwen3:4b` for complex
cybersecurity or detailed reasoning tasks, and `qwen2.5-coder:7b` for coding
and debugging. Suggestions never change the selected model by themselves;
the user must choose “Use model” or select a model in Settings. The current
selection stays visible in the chat header, including when that model is not
installed. DUM-E explains unavailable recommendations, never downloads models,
and does not silently change a saved selection when opening a conversation.

The chat UI uses the streaming endpoint so generated text appears as Ollama
produces it. The stream emits `token`, `complete`, or `error` events. A
completed event includes the persisted messages and measured time-to-first-token,
total elapsed generation time, Ollama token counts, prompt-evaluation duration,
generation tokens per second, and model-load duration when available. The chat
UI sends the first streamed text to the transcript immediately, batches
subsequent token updates to animation frames, and defers Markdown rendering
until generation completes.
If the stream ends early, the user message is marked failed and can be retried;
partial assistant text is not stored as a completed answer. The Stop button
cancels the current request. The older JSON endpoint remains available for
compatibility.

Generation settings use Ollama's common `options` fields (`num_predict`,
`num_ctx`, and `temperature`) and top-level `keep_alive`. When enabled, DUM-E
passes `think: false` only to `qwen3:*` models, which support Ollama's Qwen 3
thinking switch; it does not send that option to `qwen2.5-coder:7b`. Set
`DUME_OLLAMA_DISABLE_QWEN3_THINKING=false` to retain Qwen 3's extended reasoning.
Conversation context sent to Ollama is limited to the newest messages and
combined character budget; the full local SQLite history is not deleted.

For example:

```bash
curl -X POST http://127.0.0.1:8000/api/ai/chat \
  -H 'Content-Type: application/json' \
  -d '{"model":"qwen3:4b","mode":"beginner","message":"Explain Linux file permissions."}'
```

The model must be installed locally. `mode` accepts `beginner` or `expert`;
`conversation_id` may be supplied to add the turn to an existing conversation.
Failed Ollama requests leave the user message marked as failed so it can be
retried from the chat history. The older `messages` request shape remains
supported for compatibility.

Conversation creation accepts an optional title (1–120 characters), model, and
mode. Messages are limited to 8,000 characters. Invalid data returns HTTP 422;
missing conversations return 404; invalid retries return 409. AI errors return
503 (Ollama unavailable), 504 (timeout), 404 (model not installed), or 502
(invalid Ollama response). The API supports CORS DELETE requests for the local
frontend.

Chat history is stored in the same SQLite database as activities. Deleting a
conversation cascades to its messages; clearing a conversation keeps the empty
conversation. Neither operation deletes activity records.

## Current development status

- **Stage 1 complete:** Compact chat-first UI, local Ollama model selection,
  Beginner/Expert modes, persistent conversation history, retry for failed
  messages, Markdown responses with copyable syntax-highlighted code, streamed
  tokens, cancellation, bounded context, and generation performance metrics.
- **Phase 3 complete:** Optional Tavily-backed Internet Research, automatic and
  manual routing, local-only fallback when research is unavailable, source
  links, bounded caching, and untrusted-source prompt-injection safeguards.
- **Phase 4 implemented:** Opt-in browser screen sharing, local OCR and screen
  context, X11 active-window metadata where available, chat context injection,
  optional error suggestions, and immediate stop/clear controls.
- **Phase 5 implemented:** Terminal Intelligence — deterministic parsing and
  safety-filtered analysis for Linux commands, Python/APT/pip/build/permission/network
  errors, Nmap port/service scans, Metasploit output, Wireshark/tshark/tcpdump
  traffic, and `ss`/`netstat`/`systemctl` port/service state; contextual UI card
  and manual paste analyzer inside the chat interface; ephemeral follow-up chat
  context; and advisory model recommendations (`qwen3:0.6b`, `qwen3:4b`,
  `qwen2.5-coder:7b`) with offline fallback.
- **Not implemented:** Tauri desktop packaging, floating icon, background
  terminal daemon monitoring, and voice.
- **Privacy and safety:** Conversation and activity data are stored in the
  local SQLite database. Prompts are sent to the configured Ollama service.
  When Internet Research is enabled, only the explicitly submitted query is
  sent to Tavily; screen images and OCR context are excluded. Screen sharing
  requires explicit user action and browser permission. DUM-E does not read the
  clipboard, monitor the terminal, execute commands, or download models.
  Current validation was performed in Kali GNOME/Wayland; live capture and OCR
  on XFCE/X11 still require testing in that desktop environment.

## Troubleshooting

- **Ollama unavailable:** Start the local Ollama service (`ollama serve` if it
  is not already running), verify `ollama list`, and confirm
  `DUME_OLLAMA_BASE_URL` points to the local API (default
  `http://localhost:11434`).
- **No models listed:** DUM-E only uses models already installed. Install a
  model yourself using Ollama, then use the refresh button in AI Chat.
- **Slow model response:** Streaming displays tokens as they arrive, but model
  speed still depends on the selected model and available CPU/GPU memory. Use
  `qwen3:0.6b` for faster replies or lower `DUME_OLLAMA_NUM_PREDICT` /
  `DUME_OLLAMA_NUM_CTX` in `backend/.env`. The timeout defaults to 180 seconds
  (maximum 600). Qwen 3 extended reasoning is disabled by default; set
  `DUME_OLLAMA_DISABLE_QWEN3_THINKING=false` if you prefer it.
- **Backend unavailable in the UI:** Start the FastAPI command in the backend
  terminal and verify `http://127.0.0.1:8000/api/health`. If using a different
  frontend origin, add it to `DUME_FRONTEND_ORIGINS`.
- **Frontend dependencies/build:** From `frontend/`, run `npm install` and
  `npm run build`. For Python environment issues on Kali, install
  `python3-venv` and recreate the backend virtual environment if necessary.
- **Screen OCR unavailable:** Install the local engine with
  `sudo apt install tesseract-ocr`, ensure the backend virtualenv has Pillow
  (`python -m pip install -r backend/requirements.txt`), and restart Uvicorn.
- **Active-window details missing:** `xdotool`/`wmctrl` metadata is available
  only in X11 sessions; Wayland may provide only the browser's selected share
  label and locally recognized screen text.

## Verification

From `frontend/`, run `npm run build` to type-check and create a production
build. Run the backend regression tests with:

```bash
cd /home/kali/DUM-E/backend
.venv/bin/python -m unittest discover -s tests -v
```

For a live backend check, start the API as shown above and use:

```bash
curl http://127.0.0.1:8000/api/health
curl http://127.0.0.1:8000/api/system/info
curl http://127.0.0.1:8000/api/status
curl http://127.0.0.1:8000/api/activities
curl http://127.0.0.1:8000/api/ai/status
curl http://127.0.0.1:8000/api/ai/models
curl http://127.0.0.1:8000/api/conversations
```

To see SSE events without a browser, use:

```bash
curl -N http://127.0.0.1:8000/api/ai/chat/stream \
  -H 'Content-Type: application/json' \
  -d '{"model":"qwen3:4b","mode":"beginner","message":"Explain Linux file permissions."}'
```

When the backend is offline, the dashboard marks the connection unavailable and
provides a retry action rather than showing a successful connection.
