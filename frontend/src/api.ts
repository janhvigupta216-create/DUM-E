export interface HealthResponse {
  status: string;
  application: string;
  version: string;
}

export interface SystemInfo {
  application: {
    name: string;
    version: string;
  };
  operating_system: {
    system: string;
    release: string;
    machine: string;
    python_version: string;
  };
}

export interface ModuleStatus {
  id: string;
  name: string;
  status: "not_implemented" | "inactive" | "active" | "unavailable";
  description: string;
}

export interface AIStatus {
  status: "connected" | "unavailable";
  installed_models: number;
  detail: string;
}

export type ChatMode = "beginner" | "expert";
export type ResearchMode = "auto" | "on" | "off";

export interface ResearchSource {
  title: string;
  url: string;
  domain: string;
}

export interface ChatResearch {
  mode: ResearchMode;
  status: "local" | "completed" | "failed" | "blocked";
  used: boolean;
  reason: string;
  error: string | null;
  sources: ResearchSource[];
}

export type ResearchProgress =
  | "local"
  | "researching"
  | "generating_answer"
  | "research_failed"
  | "research_complete";

export interface ConversationSummary {
  id: number;
  title: string;
  model: string | null;
  mode: ChatMode;
  created_at: string;
  updated_at: string;
  message_count: number;
}

export interface ConversationMessage {
  id: number;
  conversation_id: number;
  role: "user" | "assistant";
  content: string;
  model: string | null;
  mode: ChatMode;
  status: "pending" | "sent" | "failed";
  created_at: string;
}

export interface ConversationDetail extends ConversationSummary {
  messages: ConversationMessage[];
}

export interface ChatTurnResponse {
  conversation: ConversationSummary;
  model: string;
  mode: ChatMode;
  response: string;
  user_message: ConversationMessage;
  assistant_message: ConversationMessage;
  research: ChatResearch;
  screen_context: ChatScreenContext;
}

export interface ProposedCommand {
  command: string;
  purpose: string;
  executed: false;
}

export interface ErrorAnalysis {
  title: string;
  category: string;
  what_happened: string;
  why_it_happened: string;
  possible_causes: string[];
  recommended_solution: string;
  investigative_commands: ProposedCommand[];
  expected_result: string;
}

export interface NmapPortEntry {
  port: number;
  protocol: string;
  state: string;
  service: string;
  version: string | null;
}

export interface NmapAnalysis {
  targets: string[];
  open_ports: NmapPortEntry[];
  closed_ports: NmapPortEntry[];
  filtered_ports: NmapPortEntry[];
  detected_services: string[];
  service_versions: string[];
  potential_security_concerns: string[];
  scan_summary: string | null;
}

export interface NetworkAnalysis {
  ip_addresses: string[];
  protocols: string[];
  ports: number[];
  listening_services: string[];
  suspicious_indicators: string[];
  unusual_traffic_patterns: string[];
}

export interface TerminalModelRecommendation {
  model: string;
  reason: string;
  installed: boolean;
  tier: "lightweight" | "coding" | "security";
}

export type TerminalAnalysisCategory =
  | "nmap_scan"
  | "metasploit_output"
  | "network_traffic"
  | "service_ports"
  | "python_error"
  | "package_error"
  | "permission_error"
  | "network_error"
  | "installation_error"
  | "linux_command"
  | "unrecognized"
  | "empty_input"
  | "privacy_blocked";

export interface TerminalAnalysis {
  status: "analyzed" | "empty" | "unrecognized" | "blocked";
  source: "manual" | "screen_observation";
  terminal_detected: boolean;
  application_detected: string;
  analysis_category: TerminalAnalysisCategory;
  category_label: string;
  main_finding: string;
  risk_level: "info" | "low" | "medium" | "high";
  explanation: string;
  recommended_next_step: string;
  error_detected: boolean;
  error_analysis: ErrorAnalysis | null;
  nmap_analysis: NmapAnalysis | null;
  network_analysis: NetworkAnalysis | null;
  proposed_commands: ProposedCommand[];
  recommended_model: TerminalModelRecommendation | null;
  privacy_rule: string | null;
  text_hash: string;
  character_count: number;
  ai_explanation: string | null;
  ai_status: "not_requested" | "completed" | "unavailable" | "skipped_privacy" | "error";
  ai_detail: string | null;
  ai_model_used: string | null;
}

export interface ChatScreenContext {
  status: "off" | "waiting" | "fresh" | "stale";
  captured_at: string | null;
  application: string | null;
  application_type: "terminal" | "code_editor" | "browser" | "security_tool" | "other" | "unknown" | null;
  window_title: string | null;
  display_surface: string | null;
  width: number | null;
  height: number | null;
  text: string | null;
  is_terminal: boolean;
  has_error: boolean;
  terminal_analysis?: TerminalAnalysis | null;
}

export type ScreenDisplaySurface = "monitor" | "window" | "browser" | "unknown";
export type ScreenObservationState = "off" | "on" | "capturing" | "analyzing" | "requesting";
export type ScreenPrivacyRule =
  | "sensitive_window_title"
  | "password_keyword"
  | "passphrase_keyword"
  | "one_time_credential_keyword"
  | "recovery_phrase_keyword"
  | "seed_phrase_keyword"
  | "private_key_keyword"
  | "secret_key_keyword"
  | "credit_card_number_keyword"
  | "card_verification_keyword"
  | "api_key_assignment"
  | "access_token_assignment"
  | "refresh_token_assignment"
  | "client_secret_assignment"
  | "authorization_assignment"
  | "credential_assignment"
  | "aws_access_key_pattern"
  | "github_token_pattern"
  | "tavily_key_pattern"
  | "bearer_token_pattern";

export interface ScreenContext extends ChatScreenContext {
  suggestion: string | null;
  suggestion_id: string | null;
}

export type ScreenOcrStatus = "available" | "unavailable" | "error";

export interface ScreenStatus {
  observation: "off" | "on" | "analyzing";
  ocr_available: boolean;
  ocr_status: ScreenOcrStatus;
  ocr_detail: string;
  context: Omit<ScreenContext, "text" | "is_terminal" | "has_error" | "suggestion" | "suggestion_id">;
  capture_interval_seconds: number;
  context_max_age_seconds: number;
}

export interface ScreenStartResponse {
  observation: "on";
  session_token: string;
  capture_interval_seconds: number;
}

export interface ScreenCaptureResponse {
  observation: "on" | "suspended";
  changed: boolean;
  detail: string;
  context: ScreenContext;
  privacy_rule: ScreenPrivacyRule | null;
  active_application: string | null;
  diagnostics: {
    screenshot_status: "success";
    ocr_status: "success" | "skipped";
    ocr_characters: number | null;
  } | null;
}

export interface ChatPerformanceMetrics {
  time_to_first_token_ms: number | null;
  total_generation_ms: number;
  generated_tokens: number | null;
  tokens_per_second: number | null;
  model_load_duration_ns: number | null;
  ollama_total_duration_ns: number | null;
  prompt_tokens: number | null;
  prompt_evaluation_duration_ns: number | null;
  evaluation_duration_ns: number | null;
}

export interface ChatStreamComplete extends ChatTurnResponse {
  metrics: ChatPerformanceMetrics;
}

export interface Activity {
  id: number;
  activity_type: string;
  title: string;
  description: string | null;
  status: string;
  created_at: string;
}

const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000/api").replace(
  /\/$/,
  "",
);

export class ApiError extends Error {
  constructor(message: string, readonly status: number | null) {
    super(message);
    this.name = "ApiError";
  }
}

function isLoopbackScreenApi(): boolean {
  try {
    const hostname = new URL(apiBaseUrl).hostname.toLowerCase();
    return ["127.0.0.1", "localhost", "::1", "[::1]"].includes(hostname);
  } catch {
    return false;
  }
}

function requireLoopbackScreenApi(): void {
  if (!isLoopbackScreenApi()) {
    throw new ApiError("Screen observation is restricted to a loopback backend.", null);
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl}${path}`, {
      ...init,
      headers: {
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...init?.headers,
      },
    });
  } catch {
    throw new ApiError("Cannot reach the DUM-E backend. Check that the API is running.", null);
  }

  const body: unknown = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const detail =
      typeof body === "object" && body !== null && "detail" in body
        ? String(body.detail)
        : response.statusText;
    throw new ApiError(detail || `Request failed (${response.status}).`, response.status);
  }
  return body as T;
}

export async function streamChat(
  payload: {
    model: string;
    mode: ChatMode;
    research_mode: ResearchMode;
    screen_session_token?: string;
    terminal_context?: string;
    conversation_id: number;
    message?: string;
    retry_message_id?: number;
  },
  onToken: (text: string) => void,
  signal: AbortSignal,
  onResearchProgress?: (progress: ResearchProgress) => void,
): Promise<ChatStreamComplete> {
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl}/ai/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify(payload),
      signal,
    });
  } catch (caught) {
    if (caught instanceof DOMException && caught.name === "AbortError") throw caught;
    throw new ApiError("Cannot reach the DUM-E backend. Check that the API is running.", null);
  }

  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body: unknown = await response.json();
      if (typeof body === "object" && body !== null && "detail" in body) {
        detail = String(body.detail);
      }
    } catch {
      detail = response.statusText || `Request failed (${response.status}).`;
    }
    throw new ApiError(detail || `Request failed (${response.status}).`, response.status);
  }
  if (!response.body) {
    throw new ApiError("The backend did not provide a streaming response.", response.status);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let result: ChatStreamComplete | null = null;
  const processFrame = (frame: string) => {
    let eventName = "message";
    const dataLines: string[] = [];
    for (const line of frame.split(/\r?\n/)) {
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    }
    if (!dataLines.length) return;
    let data: unknown;
    try {
      data = JSON.parse(dataLines.join("\n"));
    } catch {
      throw new ApiError("The backend sent malformed streaming data.", null);
    }
    if (eventName === "token") {
      if (typeof data === "object" && data !== null && "text" in data && typeof data.text === "string") {
        onToken(data.text);
      }
    } else if (eventName === "status") {
      if (typeof data === "object" && data !== null && "status" in data) {
        const status = data.status;
        if (
          status === "researching"
          || status === "generating_answer"
          || status === "research_failed"
        ) {
          onResearchProgress?.(status);
        }
      }
    } else if (eventName === "error") {
      const detail =
        typeof data === "object" && data !== null && "detail" in data
          ? String(data.detail)
          : "The AI response stream failed.";
      throw new ApiError(detail, null);
    } else if (eventName === "complete") {
      result = data as ChatStreamComplete;
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      buffer += decoder.decode(value, { stream: !done });
      const frames = buffer.split(/\r?\n\r?\n/);
      buffer = frames.pop() ?? "";
      for (const frame of frames) processFrame(frame);
      if (done) {
        if (buffer.trim()) processFrame(buffer);
        break;
      }
    }
  } catch (caught) {
    if (caught instanceof DOMException && caught.name === "AbortError") throw caught;
    if (caught instanceof ApiError) throw caught;
    throw new ApiError("The response stream was interrupted. Retry the message.", null);
  } finally {
    reader.releaseLock();
  }

  if (!result) {
    throw new ApiError("The response stream ended before DUM-E completed its answer. Retry the message.", null);
  }
  return result;
}

export function getScreenStatus(): Promise<ScreenStatus> {
  requireLoopbackScreenApi();
  return request<ScreenStatus>("/screen/status");
}

export function startScreenObservation(): Promise<ScreenStartResponse> {
  requireLoopbackScreenApi();
  return request<ScreenStartResponse>("/screen/start", {
    method: "POST",
    body: JSON.stringify({ consent: true }),
  });
}

export function stopScreenObservation(): Promise<void> {
  requireLoopbackScreenApi();
  return request<void>("/screen/stop", { method: "POST" });
}

export function captureScreenFrame(
  payload: {
    session_token: string;
    image_base64: string;
    display_surface: ScreenDisplaySurface;
    window_label: string | null;
  },
  signal: AbortSignal,
): Promise<ScreenCaptureResponse> {
  requireLoopbackScreenApi();
  return request<ScreenCaptureResponse>("/screen/capture", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function clearScreenContext(): Promise<void> {
  requireLoopbackScreenApi();
  return request<void>("/screen/context", { method: "DELETE" });
}

export function notifyScreenObservationStopped(): boolean {
  if (!isLoopbackScreenApi()) return false;
  return navigator.sendBeacon(
    `${apiBaseUrl}/screen/stop`,
    new Blob([], { type: "text/plain" }),
  );
}

export function analyzeTerminalOutput(
  payload: {
    text: string;
    source?: "manual" | "screen_observation";
    application_hint?: string | null;
    window_title?: string | null;
    mode?: ChatMode;
    model?: string | null;
    use_ai?: boolean;
  },
  signal?: AbortSignal,
): Promise<TerminalAnalysis> {
  return request<TerminalAnalysis>("/terminal/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}
