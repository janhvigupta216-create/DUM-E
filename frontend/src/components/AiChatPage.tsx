import {
  Children,
  isValidElement,
  memo,
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Camera,
  Check,
  CircleAlert,
  CircleCheck,
  Clock3,
  ClipboardCopy,
  Eye,
  EyeOff,
  History,
  LoaderCircle,
  Plus,
  RefreshCw,
  Settings,
  Shield,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import ReactMarkdown from "react-markdown";
import { PrismLight as SyntaxHighlighter } from "react-syntax-highlighter";
import bash from "react-syntax-highlighter/dist/esm/languages/prism/bash";
import css from "react-syntax-highlighter/dist/esm/languages/prism/css";
import diff from "react-syntax-highlighter/dist/esm/languages/prism/diff";
import javascript from "react-syntax-highlighter/dist/esm/languages/prism/javascript";
import json from "react-syntax-highlighter/dist/esm/languages/prism/json";
import markup from "react-syntax-highlighter/dist/esm/languages/prism/markup";
import python from "react-syntax-highlighter/dist/esm/languages/prism/python";
import sql from "react-syntax-highlighter/dist/esm/languages/prism/sql";
import typescript from "react-syntax-highlighter/dist/esm/languages/prism/typescript";
import yaml from "react-syntax-highlighter/dist/esm/languages/prism/yaml";
import remarkGfm from "remark-gfm";

import {
  ApiError,
  analyzeTerminalOutput,
  captureScreenFrame,
  clearScreenContext,
  getScreenStatus,
  notifyScreenObservationStopped,
  request,
  startScreenObservation,
  stopScreenObservation,
  streamChat,
  type ChatMode,
  type ChatPerformanceMetrics,
  type ConversationDetail,
  type ConversationMessage,
  type ConversationSummary,
  type ResearchMode,
  type ResearchProgress,
  type ScreenContext,
  type ScreenDisplaySurface,
  type ScreenOcrStatus,
  type ScreenObservationState,
  type ScreenPrivacyRule,
  type TerminalAnalysis,
} from "../api";
import TerminalAnalysisCard from "./TerminalAnalysisCard";

interface OllamaModel {
  name: string;
  size: number | null;
  parameter_size: string | null;
}

type ScreenDiagnosticStatus =
  | "not-run"
  | "pending"
  | "success"
  | "failed"
  | "skipped"
  | "unknown";
const DEFAULT_MODEL = "qwen3:0.6b";

function storedResearchMode(): ResearchMode {
  const saved = window.localStorage.getItem("dume.researchMode");
  return saved === "on" || saved === "off" ? saved : "auto";
}

function storedScreenSuggestionsEnabled(): boolean {
  return window.localStorage.getItem("dume.screenSuggestions") === "true";
}

function frameFromVideo(
  video: HTMLVideoElement,
  stream: MediaStream,
): {
  image_base64: string;
  display_surface: ScreenDisplaySurface;
  window_label: string | null;
  width: number;
  height: number;
} {
  const track = stream.getVideoTracks()[0];
  if (!track || track.readyState !== "live") {
    throw new Error("The shared screen stream is no longer active.");
  }
  const sourceWidth = video.videoWidth;
  const sourceHeight = video.videoHeight;
  if (sourceWidth < 1 || sourceHeight < 1) {
    throw new Error("The selected screen is not ready. Try capturing again.");
  }
  const width = Math.min(sourceWidth, 1600);
  const height = Math.round(sourceHeight * (width / sourceWidth));
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  try {
    const context = canvas.getContext("2d", { alpha: false });
    if (!context) throw new Error("The browser could not prepare a local screen frame.");
    context.drawImage(video, 0, 0, width, height);
    const dataUrl = canvas.toDataURL("image/jpeg", 0.78);
    const separator = dataUrl.indexOf(",");
    if (separator < 0) throw new Error("The browser returned an invalid screen frame.");
    const displaySurface = track.getSettings().displaySurface;
    return {
      image_base64: dataUrl.slice(separator + 1),
      width,
      height,
      display_surface:
        displaySurface === "monitor" || displaySurface === "window" || displaySurface === "browser"
          ? displaySurface
          : "unknown",
      window_label:
        displaySurface && displaySurface !== "monitor"
          ? track.label.slice(0, 200) || null
          : null,
    };
  } finally {
    canvas.width = 0;
    canvas.height = 0;
  }
}

interface ModelRecommendation {
  model: string;
  reason: string;
}

SyntaxHighlighter.registerLanguage("bash", bash);
SyntaxHighlighter.registerLanguage("shell", bash);
SyntaxHighlighter.registerLanguage("css", css);
SyntaxHighlighter.registerLanguage("diff", diff);
SyntaxHighlighter.registerLanguage("javascript", javascript);
SyntaxHighlighter.registerLanguage("json", json);
SyntaxHighlighter.registerLanguage("html", markup);
SyntaxHighlighter.registerLanguage("markup", markup);
SyntaxHighlighter.registerLanguage("python", python);
SyntaxHighlighter.registerLanguage("sql", sql);
SyntaxHighlighter.registerLanguage("typescript", typescript);
SyntaxHighlighter.registerLanguage("yaml", yaml);

function formatModelSize(bytes: number | null): string {
  return bytes === null ? "" : `${(bytes / 1_000_000_000).toFixed(1)} GB`;
}

function formatDuration(milliseconds: number): string {
  return milliseconds < 1000 ? `${Math.round(milliseconds)} ms` : `${(milliseconds / 1000).toFixed(1)} s`;
}

function diagnosticStatusLabel(status: ScreenDiagnosticStatus): string {
  switch (status) {
    case "not-run":
      return "Not run";
    case "pending":
      return "Pending";
    case "success":
      return "Success";
    case "failed":
      return "Failed";
    case "skipped":
      return "Skipped";
    case "unknown":
      return "Unknown";
  }
}

function privacyRuleLabel(rule: ScreenPrivacyRule | null): string {
  switch (rule) {
    case "sensitive_window_title":
      return "Sensitive window title";
    case "password_keyword":
      return "Password keyword";
    case "passphrase_keyword":
      return "Passphrase keyword";
    case "one_time_credential_keyword":
      return "One-time credential keyword";
    case "recovery_phrase_keyword":
      return "Recovery-phrase keyword";
    case "seed_phrase_keyword":
      return "Seed-phrase keyword";
    case "private_key_keyword":
      return "Private-key keyword";
    case "secret_key_keyword":
      return "Secret-key keyword";
    case "credit_card_number_keyword":
      return "Credit-card-number keyword";
    case "card_verification_keyword":
      return "Card-verification keyword";
    case "api_key_assignment":
      return "API-key assignment";
    case "access_token_assignment":
      return "Access-token assignment";
    case "refresh_token_assignment":
      return "Refresh-token assignment";
    case "client_secret_assignment":
      return "Client-secret assignment";
    case "authorization_assignment":
      return "Authorization assignment";
    case "credential_assignment":
      return "Credential assignment";
    case "aws_access_key_pattern":
      return "AWS access-key pattern";
    case "github_token_pattern":
      return "GitHub token pattern";
    case "tavily_key_pattern":
      return "Tavily key pattern";
    case "bearer_token_pattern":
      return "Bearer-token pattern";
    default:
      return "None";
  }
}

function recommendModel(prompt: string, mode: ChatMode): ModelRecommendation {
  const isCodingTask =
    /\b(code|coding|program(?:ming)?|script|debug(?:ging)?|bug|stack trace|traceback|compile|compiler|implement|refactor|function|class|typescript|javascript|python|sql|unit tests?|test suite|pip|apt|dpkg|npm|makefile|wheel)\b/i.test(
      prompt,
    );
  if (isCodingTask) {
    return { model: "qwen2.5-coder:7b", reason: "Coding, tracebacks, and build debugging" };
  }

  const isSecurityTopic =
    /\b(cyber[\s-]?security|security|vulnerabilit(?:y|ies)|exploit|malware|incident response|threat|forensic|hardening|authentication|encryption|cryptograph(?:y|ic)|firewall|network|phishing|ransomware|intrusion|penetration test|nmap|metasploit|msfconsole|wireshark|tshark|tcpdump|ports?|packet)\b/i.test(
      prompt,
    );
  const isComplexReasoning =
    /\b(complex|detailed|in[- ]depth|deep dive|analy[sz]e|reason(?:ing)?|compare|investigat(?:e|ion)|evaluate|assess|step[- ]by[- ]step|expert|trade[- ]?offs?)\b/i.test(
      prompt,
    );
  if ((isSecurityTopic && (isComplexReasoning || mode === "expert")) || isComplexReasoning) {
    return {
      model: "qwen3:4b",
      reason: isSecurityTopic ? "Complex cybersecurity reasoning" : "Detailed reasoning",
    };
  }
  return { model: DEFAULT_MODEL, reason: "Simple questions and quick responses" };
}

function plainText(value: ReactNode): string {
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (Array.isArray(value)) return value.map(plainText).join("");
  if (isValidElement<{ children?: ReactNode }>(value)) return plainText(value.props.children);
  return "";
}

function CodeBlock({ code, language }: { code: string; language?: string }) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");

  async function copyCode() {
    try {
      if (!navigator.clipboard) throw new Error("Clipboard access is unavailable.");
      await navigator.clipboard.writeText(code);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
    window.setTimeout(() => setCopyState("idle"), 1800);
  }

  return (
    <div className="code-block">
      <div className="code-block-toolbar">
        <span>{language || "CODE"} <span>· NOT EXECUTED</span></span>
        <button onClick={() => void copyCode()} aria-label={copyState === "copied" ? "Code copied" : "Copy code"}>
          {copyState === "copied" ? <Check size={12} /> : <ClipboardCopy size={12} />}
          {copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy"}
        </button>
      </div>
      <SyntaxHighlighter
        language={language}
        PreTag="div"
        customStyle={{
          margin: 0,
          padding: "11px 13px",
          background: "transparent",
          fontSize: "10px",
          lineHeight: 1.65,
          overflowX: "auto",
        }}
        codeTagProps={{ style: { fontFamily: '"SFMono-Regular", Consolas, monospace' } }}
      >
        {code}
      </SyntaxHighlighter>
    </div>
  );
}

const ChatMessageBubble = memo(function ChatMessageBubble({
  message,
  onRetry,
  retryDisabled,
  performance,
}: {
  message: ConversationMessage;
  onRetry: (messageId: number) => void;
  retryDisabled: boolean;
  performance?: ChatPerformanceMetrics;
}) {
  return (
    <article className={`chat-message ${message.role === "user" ? "user-message" : "assistant-message"}`}>
      {message.role === "assistant" && <div className="chat-avatar"><Shield size={15} /></div>}
      <div className="message-body">
        <div className="message-meta">
          <span className="message-author">{message.role === "assistant" ? "DUM-E" : "You"}</span>
          {message.model && <span className="message-model">{message.model} · {message.mode}</span>}
        </div>
        <div className="message-content">
          {message.role === "assistant" && message.status !== "pending" ? (
            <ReactMarkdown
              remarkPlugins={[remarkGfm]}
              components={{
                a: ({ href, children }) => (
                  <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>
                ),
                pre: ({ children }) => {
                  const codeNode = Children.toArray(children).find((child) =>
                    isValidElement<{ className?: string; children?: ReactNode }>(child),
                  );
                  if (!isValidElement<{ className?: string; children?: ReactNode }>(codeNode)) {
                    return <pre>{children}</pre>;
                  }
                  const className = codeNode.props.className ?? "";
                  const language = /language-([\w-]+)/.exec(className)?.[1];
                  const knownLanguage = language && [
                    "bash", "shell", "css", "diff", "javascript", "json", "html",
                    "markup", "python", "sql", "typescript", "yaml",
                  ].includes(language) ? language : undefined;
                  return (
                    <CodeBlock
                      code={plainText(codeNode.props.children).replace(/\n$/, "")}
                      language={knownLanguage}
                    />
                  );
                },
              }}
            >
              {message.content}
            </ReactMarkdown>
          ) : (
            <p>{message.content}</p>
          )}
        </div>
        <div className="message-footer">
          <span className="message-time"><Clock3 size={11} /> {new Date(message.created_at).toLocaleString()}</span>
          {message.status === "failed" && (
            <span className="failed-message-state">
              Not sent
              <button onClick={() => onRetry(message.id)} disabled={retryDisabled}>
                {retryDisabled ? <LoaderCircle className="spin" size={12} /> : <RefreshCw size={12} />}
                Retry
              </button>
            </span>
          )}
        </div>
        {message.role === "assistant" && performance && (
          <div className="message-performance">
            {performance.time_to_first_token_ms !== null
              ? `First token ${formatDuration(performance.time_to_first_token_ms)}`
              : "First-token timing unavailable"}
            {" · "}Total {formatDuration(performance.total_generation_ms)}
            {performance.generated_tokens !== null && ` · ${performance.generated_tokens} tokens`}
            {performance.tokens_per_second !== null && ` · ${performance.tokens_per_second} tok/s`}
            {performance.model_load_duration_ns !== null &&
              ` · Model load ${formatDuration(performance.model_load_duration_ns / 1_000_000)}`}
          </div>
        )}
      </div>
      {message.role === "user" && <div className="user-chat-avatar">D</div>}
    </article>
  );
});

export default function AiChatPage({ active }: { active: boolean }) {
  const [models, setModels] = useState<OllamaModel[]>([]);
  const [selectedModel, setSelectedModel] = useState(
    () => window.localStorage.getItem("dume.selectedModel") || DEFAULT_MODEL,
  );
  const [mode, setMode] = useState<ChatMode>("beginner");
  const [researchMode, setResearchMode] = useState<ResearchMode>(storedResearchMode);
  const [researchProgress, setResearchProgress] = useState<ResearchProgress>("local");
  const [observationState, setObservationState] = useState<ScreenObservationState>("off");
  const [screenShareReady, setScreenShareReady] = useState(false);
  const [screenContext, setScreenContext] = useState<ScreenContext | null>(null);
  const [diagnosticScreenshotStatus, setDiagnosticScreenshotStatus] =
    useState<ScreenDiagnosticStatus>("not-run");
  const [diagnosticOcrStatus, setDiagnosticOcrStatus] =
    useState<ScreenDiagnosticStatus>("not-run");
  const [diagnosticOcrCharacters, setDiagnosticOcrCharacters] = useState<number | null>(null);
  const [diagnosticAiContextAttached, setDiagnosticAiContextAttached] = useState<boolean | null>(null);
  const [diagnosticPrivacyRule, setDiagnosticPrivacyRule] = useState<ScreenPrivacyRule | null>(null);
  const [diagnosticActiveApplication, setDiagnosticActiveApplication] = useState<string | null>(null);
  const [screenOcrAvailable, setScreenOcrAvailable] = useState(false);
  const [screenOcrStatus, setScreenOcrStatus] = useState<ScreenOcrStatus>("unavailable");
  const [screenOcrDetail, setScreenOcrDetail] = useState("Checking local Tesseract availability.");
  const [screenObservationError, setScreenObservationError] = useState("");
  const [screenContextMaxAge, setScreenContextMaxAge] = useState(20);
  const [screenSuggestionsEnabled, setScreenSuggestionsEnabled] = useState(
    storedScreenSuggestionsEnabled,
  );
  const [dismissedSuggestionId, setDismissedSuggestionId] = useState("");
  const [terminalDrawerOpen, setTerminalDrawerOpen] = useState(false);
  const [terminalInput, setTerminalInput] = useState("");
  const [terminalAnalyzing, setTerminalAnalyzing] = useState(false);
  const [terminalAiLoading, setTerminalAiLoading] = useState(false);
  const [terminalError, setTerminalError] = useState("");
  const [manualTerminalAnalysis, setManualTerminalAnalysis] = useState<TerminalAnalysis | null>(null);
  const [activeManualTerminalText, setActiveManualTerminalText] = useState("");
  const [dismissedTerminalHash, setDismissedTerminalHash] = useState("");
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [selectedConversationId, setSelectedConversationId] = useState<number | null>(null);
  const [messages, setMessages] = useState<ConversationMessage[]>([]);
  const [input, setInput] = useState("");
  const [loadingModels, setLoadingModels] = useState(false);
  const [ollamaConnected, setOllamaConnected] = useState<boolean | null>(null);
  const [backendAvailable, setBackendAvailable] = useState<boolean | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [sending, setSending] = useState(false);
  const [modelError, setModelError] = useState("");
  const [conversationError, setConversationError] = useState("");
  const [chatError, setChatError] = useState("");
  const [historyOpen, setHistoryOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [performanceByMessage, setPerformanceByMessage] = useState<Record<number, ChatPerformanceMetrics>>({});
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const composerInputRef = useRef<HTMLTextAreaElement | null>(null);
  const detailRequestRef = useRef(0);
  const selectedConversationIdRef = useRef<number | null>(null);
  const selectedModelRef = useRef(selectedModel);
  const sendingRef = useRef(false);
  const abortControllerRef = useRef<AbortController | null>(null);
  const temporaryMessageIdRef = useRef(-1);
  const streamTokenBufferRef = useRef<{ messageId: number; text: string } | null>(null);
  const streamFrameRef = useRef<number | null>(null);
  const screenStreamRef = useRef<MediaStream | null>(null);
  const screenVideoRef = useRef<HTMLVideoElement | null>(null);
  const screenSessionTokenRef = useRef<string | null>(null);
  const screenLifecycleRef = useRef(0);
  const screenCaptureControllerRef = useRef<AbortController | null>(null);
  const screenCaptureBusyRef = useRef(false);
  selectedConversationIdRef.current = selectedConversationId;
  selectedModelRef.current = selectedModel;
  const selectedModelAvailable = models.some((model) => model.name === selectedModel);
  const recommendation = input.trim() ? recommendModel(input, mode) : null;
  const recommendedModelAvailable = models.some(
    (model) => model.name === recommendation?.model,
  );
  const modelListResolved = !loadingModels && ollamaConnected === true;
  const selectedModelUnavailable = modelListResolved && !selectedModelAvailable;
  const recommendedModelUnavailable = modelListResolved && !recommendedModelAvailable;
  const screenContextIsStale = Boolean(
    screenContext?.status === "fresh"
    && screenContext.captured_at
    && Date.now() - Date.parse(screenContext.captured_at) > screenContextMaxAge * 1000,
  );
  const screenContextDiagnosticStatus =
    screenContextIsStale || screenContext?.status === "stale"
      ? "Stale"
      : screenContext?.status === "fresh"
        ? "Fresh"
        : "Missing";
  const diagnosticTextCountLabel = diagnosticOcrCharacters !== null
    ? `${diagnosticOcrCharacters.toLocaleString()} chars`
    : diagnosticPrivacyRule === "sensitive_window_title"
      ? "OCR not run"
      : diagnosticPrivacyRule
        ? "Sensitive text detected; count unavailable"
        : "—";
  const observationEnabled = observationState === "on"
    || observationState === "capturing"
    || observationState === "analyzing";
  const observationLabel = observationState === "requesting"
    ? "REQUESTING PERMISSION"
    : observationState === "capturing"
      ? "CAPTURING SCREEN"
      : observationState === "analyzing"
        ? "ANALYZING SCREEN"
        : observationState === "on"
          ? "OBSERVATION ON"
          : "OBSERVATION OFF";
  const screenTerminalAnalysis =
    !screenContextIsStale
    && screenContext?.status === "fresh"
    && screenContext.terminal_analysis
    && (screenContext.terminal_analysis.terminal_detected || screenContext.terminal_analysis.error_detected)
      ? screenContext.terminal_analysis
      : null;
  const activeTerminalAnalysisCandidate = manualTerminalAnalysis ?? screenTerminalAnalysis;
  const activeTerminalAnalysis =
    activeTerminalAnalysisCandidate
    && (
      activeTerminalAnalysisCandidate.status === "blocked"
      || activeTerminalAnalysisCandidate.text_hash !== dismissedTerminalHash
      || !activeTerminalAnalysisCandidate.text_hash
    )
      ? activeTerminalAnalysisCandidate
      : null;
  const visibleScreenSuggestion = screenSuggestionsEnabled
    && !screenContextIsStale
    && screenContext?.status === "fresh"
    && screenContext.suggestion
    && screenContext.suggestion_id !== dismissedSuggestionId
    && !activeTerminalAnalysis
    ? screenContext.suggestion
    : null;

  const flushStreamTokenBuffer = useCallback(() => {
    if (streamFrameRef.current !== null) {
      window.cancelAnimationFrame(streamFrameRef.current);
      streamFrameRef.current = null;
    }
    const buffered = streamTokenBufferRef.current;
    streamTokenBufferRef.current = null;
    if (!buffered?.text) return;
    setMessages((current) => current.map((item) =>
      item.id === buffered.messageId
        ? { ...item, content: item.content + buffered.text }
        : item,
    ));
  }, []);

  const appendStreamToken = useCallback((
    messageId: number,
    text: string,
    firstToken: { current: boolean },
  ) => {
    if (firstToken.current) {
      firstToken.current = false;
      setMessages((current) => current.map((item) =>
        item.id === messageId
          ? { ...item, content: item.content + text }
          : item,
      ));
      return;
    }
    const buffered = streamTokenBufferRef.current;
    streamTokenBufferRef.current = {
      messageId,
      text: buffered?.messageId === messageId ? buffered.text + text : text,
    };
    if (streamFrameRef.current === null) {
      streamFrameRef.current = window.requestAnimationFrame(flushStreamTokenBuffer);
    }
  }, [flushStreamTokenBuffer]);

  const refreshModels = useCallback(async (forceRefresh = false) => {
    setLoadingModels(true);
    setModelError("");
    try {
      const installedModels = await request<OllamaModel[]>(
        `/ai/models${forceRefresh ? "?refresh=true" : ""}`,
      );
      setBackendAvailable(true);
      setOllamaConnected(true);
      setModels(installedModels);
      setModelError(
        installedModels.length === 0
          ? "No installed Ollama models were found. DUM-E will not download models automatically."
          : installedModels.some((model) => model.name === selectedModelRef.current)
            ? ""
            : `Selected model “${selectedModelRef.current}” is not installed. Choose an installed model in Settings.`,
      );
    } catch (caught) {
      const backendUnavailable = caught instanceof ApiError && caught.status === null;
      setBackendAvailable(!backendUnavailable);
      setOllamaConnected(backendUnavailable ? null : false);
      setModels([]);
      setModelError(caught instanceof Error ? caught.message : "Could not load models from Ollama.");
    } finally {
      setLoadingModels(false);
    }
  }, []);

  useEffect(() => {
    if (selectedModel && models.some((model) => model.name === selectedModel)) {
      window.localStorage.setItem("dume.selectedModel", selectedModel);
    }
  }, [models, selectedModel]);

  useEffect(() => {
    window.localStorage.setItem("dume.researchMode", researchMode);
  }, [researchMode]);

  useEffect(() => {
    window.localStorage.setItem("dume.screenSuggestions", String(screenSuggestionsEnabled));
  }, [screenSuggestionsEnabled]);

  useEffect(() => {
    let cancelled = false;
    void getScreenStatus().then((status) => {
      if (cancelled) return;
      setScreenOcrAvailable(status.ocr_available);
      setScreenOcrStatus(status.ocr_status);
      setScreenOcrDetail(status.ocr_detail);
      setScreenContextMaxAge(status.context_max_age_seconds);
      if (status.observation !== "off") {
        setObservationState("on");
        setScreenObservationError(
          "A screen session is active without a share stream in this page. Stop it, then enable observation again.",
        );
      }
    }).catch(() => {
      if (!cancelled) {
        setScreenOcrAvailable(false);
        setScreenOcrStatus("error");
        setScreenOcrDetail("The local backend could not report Tesseract status.");
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const stopObservation = useCallback(async () => {
    screenLifecycleRef.current += 1;
    screenCaptureControllerRef.current?.abort();
    screenCaptureControllerRef.current = null;
    screenSessionTokenRef.current = null;
    const stream = screenStreamRef.current;
    screenStreamRef.current = null;
    const video = screenVideoRef.current;
    if (video) video.srcObject = null;
    if (stream) {
      for (const track of stream.getTracks()) {
        track.onended = null;
        track.stop();
      }
    }
    setObservationState("off");
    setScreenShareReady(false);
    setScreenContext(null);
    setDismissedSuggestionId("");
    try {
      await stopScreenObservation();
    } catch (caught) {
      setScreenObservationError(
        caught instanceof Error
          ? `Screen capture stopped locally, but the backend did not confirm shutdown: ${caught.message}`
          : "Screen capture stopped locally, but the backend did not confirm shutdown.",
      );
    }
  }, []);

  const captureScreenNowForSession = useCallback(async (sessionId: number) => {
    const stream = screenStreamRef.current;
    const token = screenSessionTokenRef.current;
    const video = screenVideoRef.current;
    if (!stream || !token || !video) {
      if (import.meta.env.DEV) {
        console.warn("[DUM-E screen diagnostic]", {
          event: "screenshot_frame",
          capture_status: "failed",
          stage: "screen_session_setup",
          failure_type: "MissingScreenSession",
        });
      }
      return;
    }
    if (screenCaptureBusyRef.current) return;
    screenCaptureBusyRef.current = true;
    setScreenObservationError("");
    setDiagnosticScreenshotStatus("pending");
    setDiagnosticOcrStatus("pending");
    setDiagnosticOcrCharacters(null);
    setDiagnosticPrivacyRule(null);
    setDiagnosticActiveApplication(null);
    setObservationState("capturing");
    const controller = new AbortController();
    screenCaptureControllerRef.current = controller;
    let captureStage = "frame_capture";
    try {
      const frame = frameFromVideo(video, stream);
      if (import.meta.env.DEV) {
        console.info("[DUM-E screen diagnostic]", {
          event: "screenshot_frame",
          capture_status: "success",
          screenshot_width: frame.width,
          screenshot_height: frame.height,
          display_surface: frame.display_surface,
        });
      }
      captureStage = "backend_capture_and_ocr";
      setObservationState("analyzing");
      const result = await captureScreenFrame(
        {
          session_token: token,
          image_base64: frame.image_base64,
          display_surface: frame.display_surface,
          window_label: frame.window_label,
        },
        controller.signal,
      );
      if (sessionId !== screenLifecycleRef.current) return;
      setScreenContext(result.context);
      if (result.context.terminal_analysis) {
        setManualTerminalAnalysis(null);
        setActiveManualTerminalText("");
        setDismissedTerminalHash("");
      }
      setDiagnosticPrivacyRule(result.privacy_rule);
      setDiagnosticActiveApplication(result.active_application);
      const captureOcrStatus = result.diagnostics?.ocr_status
        ?? (result.privacy_rule === "sensitive_window_title"
          ? "skipped"
          : result.privacy_rule
            ? "success"
            : result.context.status === "fresh" ? "success" : "unknown");
      const captureOcrCharacters = result.diagnostics?.ocr_characters
        ?? (result.context.status === "fresh" ? result.context.text?.length ?? 0 : null);
      setDiagnosticScreenshotStatus(
        result.diagnostics?.screenshot_status ?? "success",
      );
      setDiagnosticOcrStatus(captureOcrStatus);
      setDiagnosticOcrCharacters(captureOcrCharacters);
      if (import.meta.env.DEV) {
        console.info("[DUM-E screen diagnostic]", {
          event: "screen_analysis",
          capture_status: result.diagnostics?.screenshot_status ?? "success",
          ocr_status: captureOcrStatus,
          ocr_characters: captureOcrCharacters,
          application: result.context.application,
          context_status: result.context.status,
          privacy_rule: result.privacy_rule,
        });
      }
      if (result.observation === "suspended") {
        setScreenObservationError(result.detail);
        void stopObservation();
        return;
      }
      setObservationState("on");
    } catch (caught) {
      if (
        sessionId === screenLifecycleRef.current
        && !(caught instanceof DOMException && caught.name === "AbortError")
      ) {
        const apiStatus = caught instanceof ApiError ? caught.status : null;
        if (captureStage === "frame_capture" || apiStatus === 422) {
          setDiagnosticScreenshotStatus("failed");
          setDiagnosticOcrStatus("skipped");
        } else if (apiStatus === 502) {
          setDiagnosticScreenshotStatus("success");
          setDiagnosticOcrStatus("failed");
        } else {
          setDiagnosticScreenshotStatus("unknown");
          setDiagnosticOcrStatus("unknown");
        }
        if (import.meta.env.DEV) {
          console.warn("[DUM-E screen diagnostic]", {
            event: "screenshot_frame",
            capture_status: apiStatus === 502 ? "success" : "failed",
            ocr_status: apiStatus === 502 ? "failed" : "unknown",
            stage: captureStage,
            failure_type: caught instanceof Error ? caught.name : "UnknownError",
          });
        }
        setScreenObservationError(
          caught instanceof Error ? caught.message : "The screen frame could not be analyzed.",
        );
        void stopObservation();
      }
    } finally {
      if (screenCaptureControllerRef.current === controller) {
        screenCaptureControllerRef.current = null;
      }
      screenCaptureBusyRef.current = false;
    }
  }, [stopObservation]);

  const startObservation = useCallback(async () => {
    if (!screenOcrAvailable) {
      setScreenObservationError(screenOcrDetail);
      return;
    }
    if (!navigator.mediaDevices?.getDisplayMedia) {
      setScreenObservationError("This browser does not support secure local screen sharing.");
      return;
    }
    const sessionId = ++screenLifecycleRef.current;
    setScreenObservationError("");
    setScreenContext(null);
    setDiagnosticScreenshotStatus("not-run");
    setDiagnosticOcrStatus("not-run");
    setDiagnosticOcrCharacters(null);
    setDiagnosticPrivacyRule(null);
    setDiagnosticActiveApplication(null);
    setObservationState("requesting");
    let stream: MediaStream | null = null;
    let backendStarted = false;
    try {
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: { ideal: 1, max: 5 } },
        audio: false,
      });
      if (sessionId !== screenLifecycleRef.current) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      screenStreamRef.current = stream;
      const video = screenVideoRef.current;
      if (!video) throw new Error("The local screen preview could not be initialized.");
      video.srcObject = stream;
      await video.play();

      const started = await startScreenObservation();
      backendStarted = true;
      if (sessionId !== screenLifecycleRef.current) {
        await stopScreenObservation();
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      screenSessionTokenRef.current = started.session_token;
      setScreenShareReady(true);
      if (import.meta.env.DEV) {
        console.info("[DUM-E screen diagnostic]", {
          event: "screen_share",
          capture_status: "success",
        });
      }
      for (const track of stream.getVideoTracks()) {
        track.onended = () => {
          if (sessionId === screenLifecycleRef.current) void stopObservation();
        };
      }
      setObservationState("on");
    } catch (caught) {
      if (stream) {
        stream.getTracks().forEach((track) => {
          track.onended = null;
          track.stop();
        });
      }
      if (screenStreamRef.current === stream) screenStreamRef.current = null;
      setScreenShareReady(false);
      if (screenVideoRef.current) screenVideoRef.current.srcObject = null;
      if (sessionId === screenLifecycleRef.current) {
        setDiagnosticScreenshotStatus("failed");
        setDiagnosticOcrStatus("skipped");
        setDiagnosticOcrCharacters(null);
        if (import.meta.env.DEV) {
          console.warn("[DUM-E screen diagnostic]", {
            event: "screen_share",
            capture_status: "failed",
            failure_type: caught instanceof Error ? caught.name : "UnknownError",
          });
        }
        screenSessionTokenRef.current = null;
        setObservationState("off");
        setScreenObservationError(
          caught instanceof Error
            ? caught.message
            : "Screen observation could not be started.",
        );
      }
      if (backendStarted) {
        void stopScreenObservation().catch((stopError: unknown) => {
          setScreenObservationError(
            stopError instanceof Error
              ? `Screen sharing stopped locally, but the backend session could not be stopped: ${stopError.message}`
              : "Screen sharing stopped locally, but the backend session could not be stopped.",
          );
        });
      }
    }
  }, [screenOcrAvailable, screenOcrDetail, stopObservation]);

  const captureScreenNow = useCallback(() => {
    const sessionId = screenLifecycleRef.current;
    if (!screenShareReady || !screenSessionTokenRef.current || !screenStreamRef.current) {
      setScreenObservationError("Enable screen observation before capturing a frame.");
      return;
    }
    if (screenCaptureBusyRef.current) return;
    void captureScreenNowForSession(sessionId);
  }, [captureScreenNowForSession, screenShareReady]);

  const clearObservedContext = useCallback(async () => {
    try {
      await clearScreenContext();
      setScreenContext(null);
      setDismissedSuggestionId("");
      setScreenObservationError("");
    } catch (caught) {
      setScreenObservationError(
        caught instanceof Error ? caught.message : "Screen context could not be cleared.",
      );
    }
  }, []);

  const analyzeManualTerminal = useCallback(async () => {
    setTerminalAnalyzing(true);
    setTerminalError("");
    try {
      const result = await analyzeTerminalOutput({
        text: terminalInput,
        source: "manual",
        mode,
        model: selectedModelAvailable ? selectedModel : null,
        use_ai: false,
      });
      setManualTerminalAnalysis(result);
      setActiveManualTerminalText(
        result.status === "analyzed" ? terminalInput.trim() : "",
      );
      setDismissedTerminalHash("");
      if (result.status === "analyzed") {
        setTerminalDrawerOpen(false);
      }
    } catch (caught) {
      setTerminalError(
        caught instanceof Error ? caught.message : "Terminal output could not be analyzed.",
      );
    } finally {
      setTerminalAnalyzing(false);
    }
  }, [mode, selectedModel, selectedModelAvailable, terminalInput]);

  const handleRunTerminalAiExplanation = useCallback(async (analysis: TerminalAnalysis) => {
    if (!selectedModelAvailable || terminalAiLoading) return;
    const rawText = analysis.source === "manual"
      ? activeManualTerminalText
      : screenContext?.text ?? "";
    if (!rawText.trim()) return;
    setTerminalAiLoading(true);
    setTerminalError("");
    try {
      const enriched = await analyzeTerminalOutput({
        text: rawText,
        source: analysis.source,
        application_hint: analysis.application_detected,
        window_title: analysis.source === "screen_observation" ? screenContext?.window_title : null,
        mode,
        model: selectedModel,
        use_ai: true,
      });
      if (analysis.source === "manual") {
        setManualTerminalAnalysis(enriched);
      } else {
        setScreenContext((current) =>
          current ? { ...current, terminal_analysis: enriched } : current,
        );
      }
    } catch (caught) {
      setTerminalError(
        caught instanceof Error ? caught.message : "AI terminal explanation failed.",
      );
    } finally {
      setTerminalAiLoading(false);
    }
  }, [activeManualTerminalText, mode, screenContext, selectedModel, selectedModelAvailable, terminalAiLoading]);

  const handleAskTerminalFollowUp = useCallback((analysis: TerminalAnalysis) => {
    if (!input.trim()) {
      setInput(
        `Explain this ${analysis.category_label.toLowerCase()} output (${analysis.application_detected}) and what I should check next.`,
      );
    }
    composerInputRef.current?.focus();
  }, [input]);

  const handleDismissTerminalAnalysis = useCallback(() => {
    if (manualTerminalAnalysis) {
      setManualTerminalAnalysis(null);
      setActiveManualTerminalText("");
      return;
    }
    if (screenTerminalAnalysis?.text_hash) {
      setDismissedTerminalHash(screenTerminalAnalysis.text_hash);
    }
  }, [manualTerminalAnalysis, screenTerminalAnalysis]);

  useEffect(() => () => {
    screenCaptureControllerRef.current?.abort();
    const stream = screenStreamRef.current;
    if (stream) {
      for (const track of stream.getTracks()) {
        track.onended = null;
        track.stop();
      }
    }
    if (screenSessionTokenRef.current) notifyScreenObservationStopped();
  }, []);

  const openConversation = useCallback(async (conversationId: number) => {
    const requestId = ++detailRequestRef.current;
    setResearchProgress("local");
    selectedConversationIdRef.current = conversationId;
    setSelectedConversationId(conversationId);
    setLoadingMessages(true);
    setConversationError("");
    setChatError("");
    try {
      const detail = await request<ConversationDetail>(`/conversations/${conversationId}`);
      if (requestId !== detailRequestRef.current) return;
      setMessages(detail.messages);
      setMode(detail.mode);
    } catch (caught) {
      if (requestId !== detailRequestRef.current) return;
      setMessages([]);
      setConversationError(caught instanceof Error ? caught.message : "Could not open this conversation.");
    } finally {
      if (requestId === detailRequestRef.current) setLoadingMessages(false);
    }
  }, []);

  const refreshHistory = useCallback(async (preferredId?: number | null) => {
    setLoadingHistory(true);
    setConversationError("");
    try {
      const list = await request<ConversationSummary[]>("/conversations?limit=100");
      setConversations(list);
      const preferred = preferredId === undefined ? selectedConversationIdRef.current : preferredId;
      const target = list.find((conversation) => conversation.id === preferred) ?? list[0];
      if (target) {
        await openConversation(target.id);
      } else {
        detailRequestRef.current += 1;
        selectedConversationIdRef.current = null;
        setSelectedConversationId(null);
        setMessages([]);
      }
    } catch (caught) {
      setConversationError(caught instanceof Error ? caught.message : "Could not load conversation history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [openConversation]);

  useEffect(() => {
    if (active) {
      void refreshModels();
      void refreshHistory();
    }
  }, [active, refreshHistory, refreshModels]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages, sending, messagesEndRef]);

  useEffect(() => () => {
    if (streamFrameRef.current !== null) {
      window.cancelAnimationFrame(streamFrameRef.current);
    }
  }, []);

  const handleSend = useCallback(async (prompt: string) => {
    const content = prompt.trim();
    if (!content || !selectedModelAvailable || sendingRef.current) return false;

    sendingRef.current = true;
    setSending(true);
    setChatError("");
    setDiagnosticAiContextAttached(null);
    setResearchProgress("local");
    let conversationId = selectedConversationId;
    const userTemporaryId = temporaryMessageIdRef.current--;
    const assistantTemporaryId = temporaryMessageIdRef.current--;
    const controller = new AbortController();
    abortControllerRef.current = controller;
    try {
      if (conversationId === null) {
        const created = await request<ConversationSummary>("/conversations", {
          method: "POST",
          body: JSON.stringify({ model: selectedModel, mode }),
        });
        conversationId = created.id;
        selectedConversationIdRef.current = created.id;
        setSelectedConversationId(created.id);
        setConversations((current) => [created, ...current]);
      }
      const createdAt = new Date().toISOString();
      const userDraft: ConversationMessage = {
        id: userTemporaryId,
        conversation_id: conversationId,
        role: "user",
        content,
        model: selectedModel,
        mode,
        status: "pending",
        created_at: createdAt,
      };
      const assistantDraft: ConversationMessage = {
        id: assistantTemporaryId,
        conversation_id: conversationId,
        role: "assistant",
        content: "",
        model: selectedModel,
        mode,
        status: "pending",
        created_at: createdAt,
      };
      setMessages((current) => [...current, userDraft, assistantDraft]);
      const firstToken = { current: true };
      const result = await streamChat(
        {
          conversation_id: conversationId,
          model: selectedModel,
          mode,
          research_mode: researchMode,
          ...(screenSessionTokenRef.current
            ? { screen_session_token: screenSessionTokenRef.current }
            : {}),
          ...(activeManualTerminalText
            ? { terminal_context: activeManualTerminalText }
            : {}),
          message: content,
        },
        (token) => {
          appendStreamToken(assistantTemporaryId, token, firstToken);
        },
        controller.signal,
        setResearchProgress,
      );
      setDiagnosticAiContextAttached(result.screen_context.status === "fresh");
      flushStreamTokenBuffer();
      setResearchProgress(
        result.research.status === "failed"
          ? "research_failed"
          : result.research.status === "completed"
            ? "research_complete"
            : "local",
      );
      if (selectedConversationIdRef.current === conversationId) {
        setSelectedConversationId(result.conversation.id);
        setMessages((current) => [
          ...current.filter((item) => item.id !== userTemporaryId && item.id !== assistantTemporaryId),
          result.user_message,
          result.assistant_message,
        ]);
        setPerformanceByMessage((current) => ({
          ...current,
          [result.assistant_message.id]: result.metrics,
        }));
      }
      setConversations((current) => [
        result.conversation,
        ...current.filter((item) => item.id !== result.conversation.id),
      ]);
      return true;
    } catch (caught) {
      setMessages((current) => current.filter((item) =>
        item.id !== userTemporaryId && item.id !== assistantTemporaryId,
      ));
      if (conversationId !== null) {
        await refreshHistory(conversationId);
      }
      setChatError(
        caught instanceof DOMException && caught.name === "AbortError"
          ? "Generation stopped. The saved message can be retried."
          : caught instanceof Error
            ? caught.message
            : "The AI response could not be generated.",
      );
      if (caught instanceof DOMException && caught.name === "AbortError") {
        setResearchProgress("local");
      }
      return false;
    } finally {
      flushStreamTokenBuffer();
      abortControllerRef.current = null;
      sendingRef.current = false;
      setSending(false);
    }
  }, [activeManualTerminalText, appendStreamToken, flushStreamTokenBuffer, mode, refreshHistory, researchMode, selectedConversationId, selectedModel, selectedModelAvailable]);

  const retryMessage = useCallback(async (messageId: number) => {
    if (selectedConversationId === null || !selectedModelAvailable || sendingRef.current) return;
    sendingRef.current = true;
    setSending(true);
    setChatError("");
    setDiagnosticAiContextAttached(null);
    setResearchProgress("local");
    const assistantTemporaryId = temporaryMessageIdRef.current--;
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setMessages((current) => [
      ...current.map((item) =>
        item.id === messageId
          ? { ...item, status: "pending" as const }
          : item,
      ),
      {
        id: assistantTemporaryId,
        conversation_id: selectedConversationId,
        role: "assistant",
        content: "",
        model: selectedModel,
        mode,
        status: "pending",
        created_at: new Date().toISOString(),
      },
    ]);
    const firstToken = { current: true };
    try {
      const result = await streamChat(
        {
          conversation_id: selectedConversationId,
          retry_message_id: messageId,
          model: selectedModel,
          mode,
          research_mode: researchMode,
          ...(screenSessionTokenRef.current
            ? { screen_session_token: screenSessionTokenRef.current }
            : {}),
          ...(activeManualTerminalText
            ? { terminal_context: activeManualTerminalText }
            : {}),
        },
        (token) => {
          appendStreamToken(assistantTemporaryId, token, firstToken);
        },
        controller.signal,
        setResearchProgress,
      );
      setDiagnosticAiContextAttached(result.screen_context.status === "fresh");
      flushStreamTokenBuffer();
      setResearchProgress(
        result.research.status === "failed"
          ? "research_failed"
          : result.research.status === "completed"
            ? "research_complete"
            : "local",
      );
      setMessages((current) => [
        ...current.filter((item) => item.id !== assistantTemporaryId && item.id !== messageId),
        result.user_message,
        result.assistant_message,
      ]);
      setPerformanceByMessage((current) => ({
        ...current,
        [result.assistant_message.id]: result.metrics,
      }));
      setConversations((current) => [
        result.conversation,
        ...current.filter((item) => item.id !== result.conversation.id),
      ]);
    } catch (caught) {
      await openConversation(selectedConversationId);
      setChatError(
        caught instanceof DOMException && caught.name === "AbortError"
          ? "Generation stopped. The saved message can be retried."
          : caught instanceof Error
            ? caught.message
            : "The message could not be retried.",
      );
      setResearchProgress("local");
    } finally {
      flushStreamTokenBuffer();
      abortControllerRef.current = null;
      sendingRef.current = false;
      setSending(false);
    }
  }, [activeManualTerminalText, appendStreamToken, flushStreamTokenBuffer, mode, openConversation, researchMode, selectedConversationId, selectedModel, selectedModelAvailable]);

  const handleRetryMessage = useCallback((messageId: number) => {
    void retryMessage(messageId);
  }, [retryMessage]);

  function cancelGeneration() {
    abortControllerRef.current?.abort();
  }

  async function startNewConversation() {
    if (sendingRef.current) return;
    setConversationError("");
    setChatError("");
    setResearchProgress("local");
    try {
      const conversation = await request<ConversationSummary>("/conversations", {
        method: "POST",
        body: JSON.stringify({ model: selectedModel || null, mode }),
      });
      detailRequestRef.current += 1;
      selectedConversationIdRef.current = conversation.id;
      setConversations((current) => [conversation, ...current]);
      setSelectedConversationId(conversation.id);
      setMessages([]);
      setMode(conversation.mode);
      setHistoryOpen(false);
      setSettingsOpen(false);
    } catch (caught) {
      setConversationError(caught instanceof Error ? caught.message : "Could not start a new conversation.");
    }
  }

  async function clearCurrentConversation() {
    if (selectedConversationId === null || sending) return;
    if (!window.confirm("Clear all messages from this conversation? This cannot be undone.")) return;
    try {
      await request(`/conversations/${selectedConversationId}/messages`, { method: "DELETE" });
      setMessages([]);
      setChatError("");
      setInput("");
      setConversations((current) => current.map((conversation) =>
        conversation.id === selectedConversationId
          ? { ...conversation, title: "New conversation", message_count: 0, updated_at: new Date().toISOString() }
          : conversation,
      ));
    } catch (caught) {
      setConversationError(caught instanceof Error ? caught.message : "Could not clear this conversation.");
    }
  }

  async function removeConversation(conversation: ConversationSummary) {
    if (sending) return;
    if (!window.confirm(`Delete “${conversation.title}” and its messages? This cannot be undone.`)) return;
    try {
      await request<void>(`/conversations/${conversation.id}`, { method: "DELETE" });
      const remaining = conversations.filter((item) => item.id !== conversation.id);
      setConversations(remaining);
      if (selectedConversationId === conversation.id) {
        if (remaining.length > 0) {
          await openConversation(remaining[0].id);
        } else {
          detailRequestRef.current += 1;
          setSelectedConversationId(null);
          setMessages([]);
        }
      }
    } catch (caught) {
      setConversationError(caught instanceof Error ? caught.message : "Could not delete this conversation.");
    }
  }

  async function submitPrompt(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (await handleSend(input)) setInput("");
  }

  function handleInputKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void submitPrompt();
    }
  }

  return (
    <section className="ai-chat-page" hidden={!active} aria-label="AI Chat">
      <header className="companion-header">
        <div className="companion-title-row">
          <div className="companion-brand">
            <span className="companion-brand-mark"><Shield size={18} /></span>
            <span><strong>DUM-E</strong><small>AI COMPANION</small></span>
          </div>
          <div className="companion-actions">
            <button
              className={`icon-button companion-action ${historyOpen ? "active" : ""}`}
              onClick={() => {
              setHistoryOpen((open) => !open);
              setSettingsOpen(false);
              }}
              aria-label="Conversation history"
              aria-expanded={historyOpen}
              title="Conversation history"
            >
              <History size={16} />
            </button>
            <button
              className="button-primary companion-new-button"
              onClick={() => void startNewConversation()}
              disabled={sending}
            >
              <Plus size={14} /><span>New</span>
            </button>
            <button
              className={`icon-button companion-action ${settingsOpen ? "active" : ""}`}
              onClick={() => {
              setSettingsOpen((open) => !open);
              setHistoryOpen(false);
              }}
              aria-label="Settings"
              aria-expanded={settingsOpen}
              title="Settings"
            >
              <Settings size={16} />
            </button>
          </div>
        </div>
        <div className="companion-status-row">
          <span className={`ollama-indicator ${loadingModels || (ollamaConnected === null && backendAvailable !== false) ? "checking" : ollamaConnected ? "connected" : "disconnected"}`}>
            <span className="connection-dot" />
            {loadingModels || (ollamaConnected === null && backendAvailable !== false)
              ? "Checking connection"
              : backendAvailable === false
              ? "Backend unavailable"
              : !ollamaConnected
                ? "Ollama unavailable"
                : models.length
                  ? "Ollama connected"
                  : "No models installed"}
          </span>
          <span
            className={`screen-observation-status ${observationState}`}
            title={screenOcrAvailable
              ? "Screen capture starts only after you enable it and approve the browser's share prompt."
              : screenOcrDetail}
            aria-live="polite"
          >
            {observationState === "off" ? <EyeOff size={14} /> : <Eye size={14} />}
            <strong>{observationLabel}</strong>
          </span>
          <span className={`selected-model-status ${selectedModelUnavailable ? "unavailable" : ""}`}>
            Using <strong>{selectedModel || "No model selected"}</strong>
            {selectedModel && selectedModelUnavailable && <span>Not installed</span>}
          </span>
        </div>

        {historyOpen && (
          <aside className="companion-popover conversation-sidebar" aria-label="Conversation history">
            <div className="conversation-sidebar-header">
              <div><span className="eyebrow">SAVED LOCALLY</span><strong>Conversation history</strong></div>
              <button className="icon-button" onClick={() => setHistoryOpen(false)} aria-label="Close conversation history">
              <X size={15} />
              </button>
            </div>
            <div className="conversation-list">
              {loadingHistory && conversations.length === 0 ? (
              <div className="conversation-list-message"><LoaderCircle className="spin" size={15} /> Loading history…</div>
              ) : conversations.length === 0 ? (
              <div className="conversation-list-message">Your saved conversations will appear here.</div>
              ) : conversations.map((conversation) => (
              <div className={`conversation-list-item ${conversation.id === selectedConversationId ? "selected" : ""}`} key={conversation.id}>
                <button
                  className="conversation-select"
                  disabled={sending}
                  onClick={() => {
                    void openConversation(conversation.id).then(() => setHistoryOpen(false));
                  }}
                >
                  <strong>{conversation.title}</strong>
                  <span>{conversation.model ?? "No model selected"} · {conversation.message_count} messages</span>
                  <time>{new Date(conversation.updated_at).toLocaleDateString()}</time>
                </button>
                <button
                  className="conversation-delete icon-button"
                  onClick={() => void removeConversation(conversation)}
                  aria-label={`Delete ${conversation.title}`}
                  title="Delete conversation"
                  disabled={sending}
                >
                  <Trash2 size={13} />
                </button>
              </div>
              ))}
            </div>
          </aside>
        )}
      </header>

      <section className="screen-observation-panel" aria-label="Screen observation controls">
        <div className="screen-observation-heading">
          <div>
            <span className="eyebrow">LOCAL SCREEN CONTEXT</span>
            <p>
              {screenContextIsStale || screenContext?.status === "stale"
                ? "Screen context is outdated. Capture a fresh frame before asking about it."
                : screenContext?.status === "fresh"
                  ? `${screenContext.application ?? "Screen"} · captured ${screenContext.captured_at ? new Date(screenContext.captured_at).toLocaleTimeString() : "just now"}`
                  : observationState === "requesting"
                    ? "Waiting for you to approve or cancel the browser screen-share prompt."
                    : observationEnabled
                      ? screenShareReady
                        ? "Screen sharing is enabled. Click Capture now to analyze a frame."
                        : "A screen session is active in another page. Stop it and enable sharing here."
                      : "Off by default. No frame is analyzed until you enable sharing and click Capture now."}
            </p>
          </div>
          <span className={`screen-state-badge ${observationState}`}>
            <span />
            {observationLabel}
          </span>
        </div>
        <div className="screen-observation-actions">
          {observationState === "off" ? (
            <button
              type="button"
              className="button-primary"
              onClick={() => void startObservation()}
              disabled={!screenOcrAvailable}
              title={screenOcrAvailable ? "Opens the browser's explicit screen-sharing permission prompt." : screenOcrDetail}
            >
              <Eye size={13} /><span>Enable observation</span>
            </button>
          ) : (
            <button
              type="button"
              className="button-secondary screen-stop-button"
              onClick={() => void stopObservation()}
            >
              <Square size={12} /><span>Stop observation</span>
            </button>
          )}
          <button
            type="button"
            className="button-secondary"
            onClick={captureScreenNow}
            disabled={!observationEnabled || observationState !== "on" || !screenShareReady}
          >
            <Camera size={13} /><span>Capture now</span>
          </button>
          <button
            type="button"
            className={`screen-suggestion-toggle ${screenSuggestionsEnabled ? "enabled" : ""}`}
            onClick={() => setScreenSuggestionsEnabled((enabled) => !enabled)}
            aria-pressed={screenSuggestionsEnabled}
          >
            Suggestions {screenSuggestionsEnabled ? "on" : "off"}
          </button>
          <button
            type="button"
            className="screen-clear-button"
            onClick={() => void clearObservedContext()}
            disabled={!screenContext || screenContext.status === "off"}
          >
            <Trash2 size={12} /><span>Clear context</span>
          </button>
          <button
            type="button"
            className={`screen-suggestion-toggle ${terminalDrawerOpen ? "enabled" : ""}`}
            onClick={() => setTerminalDrawerOpen((open) => !open)}
            aria-expanded={terminalDrawerOpen}
          >
            <Terminal size={12} /><span>Analyze terminal</span>
          </button>
        </div>
        {terminalDrawerOpen && (
          <div className="terminal-manual-drawer" aria-label="Manual terminal output analysis">
            <textarea
              value={terminalInput}
              onChange={(event) => {
                setTerminalInput(event.target.value);
                if (terminalError) setTerminalError("");
              }}
              placeholder="Paste terminal output, error tracebacks, Nmap, Metasploit, or tshark/tcpdump output…"
              rows={3}
              maxLength={12000}
              aria-label="Terminal output to analyze"
            />
            <div className="terminal-manual-actions">
              <span>Local analysis only · commands are never executed</span>
              <div>
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() => {
                    setTerminalInput("");
                    setManualTerminalAnalysis(null);
                    setActiveManualTerminalText("");
                    setTerminalError("");
                  }}
                  disabled={terminalAnalyzing}
                >
                  Clear
                </button>
                <button
                  type="button"
                  className="button-primary"
                  onClick={() => void analyzeManualTerminal()}
                  disabled={terminalAnalyzing}
                >
                  {terminalAnalyzing ? <LoaderCircle className="spin" size={12} /> : <Terminal size={12} />}
                  <span>{terminalAnalyzing ? "Analyzing…" : "Analyze"}</span>
                </button>
              </div>
            </div>
            {terminalError && (
              <div className="screen-observation-error" role="alert">
                <CircleAlert size={13} /><span>{terminalError}</span>
              </div>
            )}
          </div>
        )}
        {import.meta.env.DEV && (
          <div
            className="screen-diagnostic-grid"
            role="status"
            aria-label="Screen pipeline diagnostics"
          >
            <span>Screenshot<strong>{diagnosticStatusLabel(diagnosticScreenshotStatus)}</strong></span>
            <span>OCR<strong>{diagnosticStatusLabel(diagnosticOcrStatus)}</strong></span>
            <span>Extracted text<strong>{diagnosticTextCountLabel}</strong></span>
            <span>Active application<strong>
              {screenContext?.application ?? diagnosticActiveApplication ?? "Unknown"}
            </strong></span>
            <span>Context<strong>{screenContextDiagnosticStatus}</strong></span>
            <span>Block reason<strong>{privacyRuleLabel(diagnosticPrivacyRule)}</strong></span>
            <span>AI context attached<strong>
              {diagnosticAiContextAttached === null
                ? "Unknown"
                : diagnosticAiContextAttached ? "Yes" : "No"}
            </strong></span>
          </div>
        )}
        {!screenOcrAvailable && (
          <p className="screen-observation-note" role="status">
            Local OCR {screenOcrStatus}: {screenOcrDetail}
          </p>
        )}
        {screenObservationError && (
          <div className="screen-observation-error" role="alert">
            <CircleAlert size={13} /><span>{screenObservationError}</span>
          </div>
        )}
        {visibleScreenSuggestion && screenContext?.suggestion_id && (
          <div className="screen-context-suggestion" role="status">
            <CircleAlert size={13} />
            <span>{visibleScreenSuggestion}</span>
            <button
              type="button"
              onClick={() => setInput("Can you explain the visible error?")}
            >
              Ask DUM-E
            </button>
            <button
              type="button"
              aria-label="Dismiss screen suggestion"
              onClick={() => setDismissedSuggestionId(screenContext.suggestion_id ?? "")}
            >
              <X size={12} />
            </button>
          </div>
        )}
        <video ref={screenVideoRef} muted playsInline aria-hidden="true" />
      </section>

      {settingsOpen && (
        <section className="companion-popover settings-popover" aria-label="Chat settings">
          <div className="conversation-sidebar-header">
            <div><span className="eyebrow">PREFERENCES</span><strong>Chat settings</strong></div>
            <button className="icon-button" onClick={() => setSettingsOpen(false)} aria-label="Close settings">
              <X size={15} />
            </button>
          </div>
          <div className="settings-content">
            <label className="settings-label" htmlFor="ollama-model">AI model</label>
            <div className="settings-model-row">
              <select
              id="ollama-model"
              value={selectedModel}
              onChange={(event) => {
                setSelectedModel(event.target.value);
                setModelError("");
              }}
              disabled={loadingModels || models.length === 0 || sending}
              >
              {selectedModel && !selectedModelAvailable && (
                <option value={selectedModel} disabled>
                  {selectedModel} · {loadingModels ? "Checking…" : selectedModelUnavailable ? "Not installed" : "Availability unknown"}
                </option>
              )}
              {!selectedModel && (
                <option value="" disabled>
                  {loadingModels ? "Loading installed models…" : "Choose an installed model"}
                </option>
              )}
              {models.map((model) => (
                <option value={model.name} key={model.name}>
                  {model.name === DEFAULT_MODEL
                    ? `${model.name} · Default / quick`
                    : model.name === "qwen3:4b"
                      ? `${model.name} · Complex reasoning`
                      : model.name === "qwen2.5-coder:7b"
                        ? `${model.name} · Coding / debugging`
                        : model.name}
                  {model.parameter_size ? ` · ${model.parameter_size}` : ""}
                  {model.size ? ` · ${formatModelSize(model.size)}` : ""}
                </option>
              ))}
              </select>
              <button
              className="icon-button"
              onClick={() => void refreshModels(true)}
              disabled={loadingModels || sending}
              aria-label="Refresh installed models"
              title="Refresh installed models"
              >
              <RefreshCw size={15} className={loadingModels ? "spin" : ""} />
              </button>
            </div>
            <span className="settings-label">Response style</span>
            <div className="mode-selector" role="group" aria-label="Response mode">
              <button className={mode === "beginner" ? "selected" : ""} onClick={() => setMode("beginner")} aria-pressed={mode === "beginner"} disabled={sending}>Beginner</button>
              <button className={mode === "expert" ? "selected" : ""} onClick={() => setMode("expert")} aria-pressed={mode === "expert"} disabled={sending}>Expert</button>
            </div>
            <div className="observation-setting">
              <span className="observation-setting-icon"><Eye size={15} /></span>
              <div>
                <strong>Screen observation</strong>
                <span>{observationLabel} · local OCR only</span>
              </div>
              <span className="future-setting">Opt-in</span>
            </div>
            <p className="settings-note">Screen sharing starts only after you enable it and approve the browser prompt. Images are processed locally and are never sent to Tavily.</p>
            {messages.length > 0 && (
              <button
              className="clear-history-button"
              onClick={() => void clearCurrentConversation()}
              disabled={sending}
              >
              <Trash2 size={14} /> Clear this conversation
              </button>
            )}
          </div>
        </section>
      )}

      <div className="chat-main companion-chat-main">
        {activeTerminalAnalysis && (
          <TerminalAnalysisCard
            analysis={activeTerminalAnalysis}
            selectedModel={selectedModel}
            selectedModelAvailable={selectedModelAvailable}
            aiLoading={terminalAiLoading}
            onAskFollowUp={handleAskTerminalFollowUp}
            onRunAiExplanation={(analysis) => void handleRunTerminalAiExplanation(analysis)}
            onSwitchModel={(modelName) => {
              setSelectedModel(modelName);
              setModelError("");
            }}
            onDismiss={handleDismissTerminalAnalysis}
          />
        )}
        <div className="chat-transcript" aria-live="polite">
          {loadingMessages ? (
            <div className="loading-state"><LoaderCircle className="spin" size={18} /> Loading conversation…</div>
          ) : messages.length === 0 && sending ? (
            <div className="loading-state"><LoaderCircle className="spin" size={18} /> DUM-E is preparing a response…</div>
          ) : messages.length === 0 ? (
            <div className="chat-welcome">
              <div className="chat-welcome-icon"><Shield size={25} /></div>
              <span className="eyebrow">OBSERVE. UNDERSTAND. ANALYZE. ASSIST.</span>
              <h2>{selectedConversationId ? "Continue this conversation" : "Hello, I’m DUM-E."}</h2>
              <p>
              {mode === "beginner"
                ? "Ask a question to get a clear, step-by-step answer. I’ll explain unfamiliar security terms as we go."
                : "Ask a question for a technically detailed answer using professional cybersecurity terminology."}
              </p>
              <div className="chat-suggestions">
              {[
                "Explain how Linux file permissions protect sensitive files.",
                "What should I check first when investigating a suspicious login?",
              ].map((suggestion) => (
                <button key={suggestion} onClick={() => setInput(suggestion)} disabled={models.length === 0 || sending}>
                  <span>{suggestion}</span><ArrowUpRight size={14} />
                </button>
              ))}
              </div>
            </div>
          ) : (
            <div className="chat-message-list">
              {messages.map((message) => (
              <ChatMessageBubble
                key={message.id}
                message={message}
                onRetry={handleRetryMessage}
                retryDisabled={sending || !selectedModelAvailable}
                performance={performanceByMessage[message.id]}
              />
              ))}
              {sending && !messages.some((message) =>
                message.role === "assistant" && message.status === "pending" && message.content,
              ) && (
              <div className="chat-message assistant-message">
                <div className="chat-avatar"><Shield size={15} /></div>
                <div className="message-body">
                  <span className="message-author">DUM-E · {selectedModel}</span>
                  <div className="typing-indicator" aria-label="DUM-E is responding">
                    <i /><i /><i /><span>Waiting for first token…</span>
                  </div>
                </div>
              </div>
              )}
              <div ref={messagesEndRef} />
            </div>
          )}
        </div>

        <div className="chat-composer-area">
          {modelError && (
            <div className="chat-alert" role="alert">
              <CircleAlert size={16} /><span>{modelError}</span>
              <button onClick={() => void refreshModels(true)}>Retry</button>
            </div>
          )}
          {conversationError && (
            <div className="chat-alert" role="alert">
              <CircleAlert size={16} /><span>{conversationError}</span>
              <button onClick={() => void refreshHistory(selectedConversationId)}>Reload history</button>
            </div>
          )}
          {recommendation && (
            <div
              className={`model-recommendation ${recommendedModelUnavailable ? "unavailable" : ""}`}
              role="status"
            >
              <div>
                <strong>Suggested: {recommendation.model}</strong>
                <span>
                  {recommendation.reason}
                  {recommendation.model === selectedModel
                    ? selectedModelAvailable
                      ? " · Already selected"
                      : selectedModelUnavailable
                        ? " · Your selected model is not installed"
                        : " · Your current selection is unchanged"
                    : recommendedModelAvailable
                      ? " · Your current model will stay selected until you choose to switch"
                      : recommendedModelUnavailable
                        ? " · Not installed; DUM-E will not download it"
                        : " · Checking installed models"}
                </span>
                {recommendedModelUnavailable && (
                  <span>Choose an installed model in Settings, or install it yourself and refresh the model list.</span>
                )}
              </div>
              {recommendedModelAvailable && recommendation.model !== selectedModel && (
                <button
                  type="button"
                  onClick={() => {
                    setSelectedModel(recommendation.model);
                    setModelError("");
                  }}
                  disabled={sending}
                >
                  Use model
                </button>
              )}
            </div>
          )}
          {!loadingModels && ollamaConnected && models.length === 0 && (
            <div className="chat-info" role="status">
              <CircleCheck size={15} /><span>Ollama is running, but no models are installed. DUM-E will not download models automatically.</span>
            </div>
          )}
          {chatError && (
            <div className="chat-alert" role="alert">
              <CircleAlert size={16} /><span>{chatError}</span>
            </div>
          )}
          <form className="chat-composer" onSubmit={(event) => void submitPrompt(event)}>
            <div className="research-mode-toolbar">
              <label htmlFor="research-mode">Web research</label>
              <select
                id="research-mode"
                value={researchMode}
                onChange={(event) => setResearchMode(event.target.value as ResearchMode)}
                disabled={sending}
                aria-label="Web research mode"
              >
                <option value="auto">Automatic</option>
                <option value="on">Research ON</option>
                <option value="off">Research OFF</option>
              </select>
              <span className={`research-progress ${researchProgress}`} role="status" aria-live="polite">
                {researchProgress === "researching"
                  ? "RESEARCHING"
                  : researchProgress === "generating_answer"
                    ? "GENERATING ANSWER"
                    : researchProgress === "research_failed"
                      ? "RESEARCH FAILED"
                      : researchProgress === "research_complete"
                        ? "INTERNET RESEARCH"
                        : "LOCAL AI"}
              </span>
            </div>
            <textarea
              ref={composerInputRef}
              value={input}
              onChange={(event) => {
              setInput(event.target.value);
              if (chatError) setChatError("");
              }}
              onKeyDown={handleInputKeyDown}
              placeholder={
              models.length
                ? "Message DUM-E…"
                : backendAvailable === false
                  ? "Start the DUM-E backend to chat…"
                  : ollamaConnected
                    ? "Install a model in Ollama to begin…"
                    : "Connect to Ollama to begin…"
              }
              rows={2}
              maxLength={8000}
              aria-label="Message DUM-E"
              disabled={!models.length || sending}
            />
            <div className="composer-footer">
              <span><Shield size={13} /> Local AI · commands are never run automatically</span>
              <div>
              <span className="character-count">{input.length.toLocaleString()} / 8,000</span>
              {sending ? (
                <button
                  type="button"
                  className="button-secondary send-button stop-generation-button"
                  onClick={cancelGeneration}
                  aria-label="Stop response generation"
                >
                  <Square size={13} /><span>Stop</span>
                </button>
              ) : (
                <button
                  type="submit"
                  className="button-primary send-button"
                  disabled={!input.trim() || !selectedModelAvailable}
                  aria-label="Send message"
                >
                  <ArrowRight size={15} /><span>Send</span>
                </button>
              )}
              </div>
            </div>
          </form>
          <p className="chat-disclaimer">
            {observationEnabled
              ? "Screen context stays local and is not sent to Tavily. AI answers can be inaccurate; verify important advice."
              : "Screen observation is off. DUM-E cannot see your current screen. AI answers can be inaccurate; verify important advice."}
          </p>
        </div>
      </div>
    </section>
  );
}
