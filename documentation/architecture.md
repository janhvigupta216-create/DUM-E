# DUM-E architecture

DUM-E runs as two independent local processes. The React/Vite frontend reads and
writes JSON over the FastAPI REST API. The API owns configuration, SQLite access,
and system information; the browser never opens the database directly.

The API is organized around `/api` route modules and can later add a WebSocket
endpoint without coupling the frontend to backend internals. This phase does
not start background monitors or execute commands.

The AI Chat page sends model-list and chat requests to the FastAPI backend. A
dedicated Ollama service caches the local Ollama `/api/tags` response before
offering or using a model, and sends conversations to `/api/chat` with the DUM-E
system prompt. The chat defaults to `qwen3:0.6b`; client-side prompt suggestions
can recommend `qwen3:4b` for complex reasoning or cybersecurity and
`qwen2.5-coder:7b` for coding and debugging. Suggestions are advisory and
require an explicit user action before changing the selected model. Chat uses
streamed responses; the browser renders the first text immediately and batches
later transcript updates to animation frames.

Internet research is an optional backend step using Tavily's asynchronous
Python SDK. A rule-based router keeps ordinary questions local and sends only
the current user question for search; the UI also exposes automatic, forced-on,
and forced-off modes. Results are bounded, normalized, deduplicated, cached,
and returned with source links. Selected research excerpts are explicitly
marked as untrusted in the Ollama prompt, and the system prompt tells the model
to ignore instructions inside web pages. Missing credentials or provider
failures are reported and fall back to a clearly labeled local answer. The
Tavily key stays in the backend environment and is never returned by an API.
The research and health APIs are included in FastAPI under `/api/research`.

No browser code contacts Ollama or Tavily directly; DUM-E does not download
models, run commands from research results, or initiate scans. Conversation
and activity history are stored in the project SQLite database. Source
references are included in the persisted assistant answer so they remain
visible when a conversation is reopened.

Screen observation is an explicit, per-page opt-in. The browser's native
`getDisplayMedia` picker asks the user to choose a monitor or window before any
frame is captured. The selected stream is downscaled in the browser and sent
only to the loopback FastAPI screen API. Pillow decodes frames in memory,
perceptual change detection skips duplicate OCR, and the local Tesseract
process reads image data through stdin; no screenshot file is stored. The
backend uses a random in-memory session token for frame and context access,
serializes capture work, terminates Tesseract on stop, and expires idle
sessions. Sensitive titles or OCR patterns suspend observation and clear
context. X11 active-window metadata is read using fixed `xdotool` and `wmctrl`
commands; under Wayland that metadata is unavailable and application detection
falls back to the selected share label and OCR text.

Fresh screen context is attached ephemerally to the selected Ollama request and
never added to SQLite conversation history. Stale or disabled context is not
passed to the model; screen-related prompts instead receive an instruction to
ask the user for a fresh authorized capture. Internet research continues to
receive only the user's typed question, never screenshots or OCR text.
Contextual error suggestions are optional, deduplicated, dismissible, and
cannot execute commands. Screen observation is off by default, and the
browser's sharing indicator remains visible while an authorized stream is
active. Screen observation is unavailable if Ollama is configured with a
non-loopback endpoint.

The backend verifies `/usr/bin/tesseract` and its English language data during
startup; `/api/screen/status` reports `available`, `unavailable`, or `error`
with a diagnostic detail. Synthetic-image OCR is covered by a local integration
test. Desktop capture still requires a user-approved browser share and is not
validated by that OCR test.

Phase 5 adds Terminal Intelligence (`backend/app/services/terminal_intelligence.py`
and `/api/terminal/*`). Terminal output from authorized fresh screen OCR or
explicit manual paste is filtered for sensitive credentials/tokens, normalized,
deduplicated via an in-memory SHA-256 cache, and parsed deterministically without
ever executing commands (`subprocess` is not used; proposed investigative commands
are advisory only). Open Nmap ports are framed neutrally as exposed listening
services rather than automatic vulnerabilities. Optional AI explanations use the
selected local Ollama model via `ollama_service` and fall back cleanly to the
deterministic analysis when Ollama is unavailable.

Activity records are stored in the project-level `database/dume.db` file by
default. Set `DUME_DATABASE_URL` in the backend environment to use another
SQLAlchemy database URL. Set `DUME_FRONTEND_ORIGINS` to a comma-separated list
of allowed browser origins when changing the local frontend address.
