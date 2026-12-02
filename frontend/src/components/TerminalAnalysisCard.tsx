import { useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronUp,
  ClipboardCopy,
  LoaderCircle,
  MessageSquarePlus,
  ShieldAlert,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";

import type { TerminalAnalysis } from "../api";

interface TerminalAnalysisCardProps {
  analysis: TerminalAnalysis;
  selectedModel: string;
  selectedModelAvailable: boolean;
  aiLoading: boolean;
  onAskFollowUp: (analysis: TerminalAnalysis) => void;
  onRunAiExplanation: (analysis: TerminalAnalysis) => void;
  onSwitchModel?: (modelName: string) => void;
  onDismiss: () => void;
}

export default function TerminalAnalysisCard({
  analysis,
  selectedModel,
  selectedModelAvailable,
  aiLoading,
  onAskFollowUp,
  onRunAiExplanation,
  onSwitchModel,
  onDismiss,
}: TerminalAnalysisCardProps) {
  const [detailsOpen, setDetailsOpen] = useState(
    Boolean(analysis.error_analysis || analysis.nmap_analysis || analysis.network_analysis),
  );
  const [copiedCommand, setCopiedCommand] = useState<string | null>(null);

  async function copyCommand(command: string) {
    try {
      if (!navigator.clipboard) return;
      await navigator.clipboard.writeText(command);
      setCopiedCommand(command);
      window.setTimeout(() => setCopiedCommand(null), 1500);
    } catch {
      // Clipboard unavailable; ignore quietly
    }
  }

  const commands = analysis.error_analysis?.investigative_commands.length
    ? analysis.error_analysis.investigative_commands
    : analysis.proposed_commands;

  const canRunAi =
    analysis.status === "analyzed"
    && selectedModelAvailable
    && !aiLoading
    && analysis.ai_status !== "completed";

  const showModelSuggestion =
    analysis.recommended_model
    && analysis.recommended_model.installed
    && analysis.recommended_model.model !== selectedModel
    && analysis.status === "analyzed";

  return (
    <section
      className={`terminal-intel-card risk-${analysis.risk_level}`}
      aria-label="Terminal intelligence analysis"
    >
      <div className="terminal-intel-header">
        <div className="terminal-intel-title-group">
          <span className="terminal-intel-icon">
            {analysis.status === "blocked" ? <ShieldAlert size={14} /> : <Terminal size={14} />}
          </span>
          <div>
            <span className="eyebrow">
              TERMINAL INTELLIGENCE · {analysis.source === "screen_observation" ? "SCREEN OCR" : "MANUAL INPUT"}
            </span>
            <div className="terminal-intel-meta">
              <span><strong>App:</strong> {analysis.application_detected}</span>
              <span><strong>Category:</strong> {analysis.category_label}</span>
              <span className={`terminal-risk-badge risk-${analysis.risk_level}`}>
                Risk: {analysis.risk_level.toUpperCase()}
              </span>
            </div>
          </div>
        </div>
        <button
          type="button"
          className="icon-button terminal-dismiss-button"
          onClick={onDismiss}
          aria-label="Dismiss terminal analysis"
          title="Dismiss"
        >
          <X size={13} />
        </button>
      </div>

      <div className="terminal-intel-body">
        <div className="terminal-intel-field">
          <span className="terminal-field-label">Main finding</span>
          <strong>{analysis.main_finding}</strong>
        </div>

        <div className="terminal-intel-field">
          <span className="terminal-field-label">Explanation</span>
          <p>{analysis.explanation}</p>
        </div>

        <div className="terminal-intel-field">
          <span className="terminal-field-label">Recommended next step</span>
          <p>{analysis.recommended_next_step}</p>
        </div>

        {showModelSuggestion && analysis.recommended_model && onSwitchModel && (
          <div className="terminal-model-hint">
            <span>
              Suggested model for this task: <strong>{analysis.recommended_model.model}</strong> ({analysis.recommended_model.reason})
            </span>
            <button
              type="button"
              onClick={() => onSwitchModel(analysis.recommended_model!.model)}
            >
              Use model
            </button>
          </div>
        )}

        {(analysis.error_analysis || analysis.nmap_analysis || analysis.network_analysis || commands.length > 0) && (
          <button
            type="button"
            className="terminal-details-toggle"
            onClick={() => setDetailsOpen((open) => !open)}
            aria-expanded={detailsOpen}
          >
            {detailsOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            <span>{detailsOpen ? "Hide structured details" : "Show structured details"}</span>
          </button>
        )}

        {detailsOpen && (
          <div className="terminal-intel-details">
            {analysis.error_analysis && (
              <div className="terminal-subpanel">
                <div className="terminal-subpanel-title">
                  <strong>{analysis.error_analysis.title}</strong>
                  <span>{analysis.error_analysis.category}</span>
                </div>
                <p><strong>What happened:</strong> {analysis.error_analysis.what_happened}</p>
                <p><strong>Why it happened:</strong> {analysis.error_analysis.why_it_happened}</p>
                {analysis.error_analysis.possible_causes.length > 0 && (
                  <div>
                    <strong>Possible causes:</strong>
                    <ul>
                      {analysis.error_analysis.possible_causes.map((cause) => (
                        <li key={cause}>{cause}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <p><strong>Recommended solution:</strong> {analysis.error_analysis.recommended_solution}</p>
                <p><strong>Expected result:</strong> {analysis.error_analysis.expected_result}</p>
              </div>
            )}

            {analysis.nmap_analysis && (
              <div className="terminal-subpanel">
                <div className="terminal-subpanel-title">
                  <strong>Nmap Port &amp; Service Breakdown</strong>
                  <span>
                    {analysis.nmap_analysis.open_ports.length} open ·{" "}
                    {analysis.nmap_analysis.closed_ports.length} closed ·{" "}
                    {analysis.nmap_analysis.filtered_ports.length} filtered
                  </span>
                </div>
                {analysis.nmap_analysis.targets.length > 0 && (
                  <p><strong>Targets:</strong> {analysis.nmap_analysis.targets.join(", ")}</p>
                )}
                {analysis.nmap_analysis.open_ports.length > 0 && (
                  <div className="terminal-port-list">
                    {analysis.nmap_analysis.open_ports.map((entry) => (
                      <span
                        className="terminal-port-chip"
                        key={`${entry.port}/${entry.protocol}`}
                      >
                        {entry.port}/{entry.protocol} · {entry.service}
                        {entry.version ? ` (${entry.version})` : ""}
                      </span>
                    ))}
                  </div>
                )}
                {analysis.nmap_analysis.potential_security_concerns.length > 0 && (
                  <ul>
                    {analysis.nmap_analysis.potential_security_concerns.map((concern) => (
                      <li key={concern}>{concern}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {analysis.network_analysis && (
              <div className="terminal-subpanel">
                <div className="terminal-subpanel-title">
                  <strong>Network Indicators</strong>
                  <span>{analysis.network_analysis.protocols.join(", ") || "Network output"}</span>
                </div>
                {analysis.network_analysis.ip_addresses.length > 0 && (
                  <p><strong>IP addresses:</strong> {analysis.network_analysis.ip_addresses.join(", ")}</p>
                )}
                {analysis.network_analysis.ports.length > 0 && (
                  <p><strong>Ports:</strong> {analysis.network_analysis.ports.join(", ")}</p>
                )}
                {(analysis.network_analysis.suspicious_indicators.length > 0
                  || analysis.network_analysis.unusual_traffic_patterns.length > 0) && (
                  <ul>
                    {[
                      ...analysis.network_analysis.suspicious_indicators,
                      ...analysis.network_analysis.unusual_traffic_patterns,
                    ].map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {commands.length > 0 && (
              <div className="terminal-subpanel">
                <div className="terminal-subpanel-title">
                  <strong>Suggested investigative commands</strong>
                  <span>NOT EXECUTED</span>
                </div>
                <div className="terminal-command-list">
                  {commands.map((item) => (
                    <div className="terminal-command-item" key={item.command}>
                      <div>
                        <code>{item.command}</code>
                        <span>{item.purpose}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => void copyCommand(item.command)}
                        aria-label={`Copy command ${item.command}`}
                      >
                        {copiedCommand === item.command ? <Check size={11} /> : <ClipboardCopy size={11} />}
                        {copiedCommand === item.command ? "Copied" : "Copy"}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {analysis.ai_status === "completed" && analysis.ai_explanation && (
          <div className="terminal-subpanel terminal-ai-panel">
            <div className="terminal-subpanel-title">
              <strong>AI Analysis ({analysis.ai_model_used ?? selectedModel})</strong>
              <span>ADVISORY ONLY</span>
            </div>
            <p>{analysis.ai_explanation}</p>
          </div>
        )}

        {analysis.ai_status === "unavailable" && analysis.ai_detail && (
          <p className="terminal-ai-unavailable">
            AI analysis unavailable ({analysis.ai_detail}). Showing local deterministic analysis.
          </p>
        )}
      </div>

      {analysis.status !== "blocked" && analysis.status !== "empty" && (
        <div className="terminal-intel-actions">
          <button
            type="button"
            className="button-secondary"
            onClick={() => onAskFollowUp(analysis)}
          >
            <MessageSquarePlus size={12} />
            <span>Ask follow-up</span>
          </button>
          <button
            type="button"
            className="button-primary"
            onClick={() => onRunAiExplanation(analysis)}
            disabled={!canRunAi}
            title={
              selectedModelAvailable
                ? `Generate AI explanation using ${selectedModel}`
                : "Select an installed Ollama model first"
            }
          >
            {aiLoading ? <LoaderCircle className="spin" size={12} /> : <Sparkles size={12} />}
            <span>
              {aiLoading
                ? "Analyzing…"
                : analysis.ai_status === "completed"
                  ? "AI explained"
                  : `Explain with ${selectedModel}`}
            </span>
          </button>
        </div>
      )}
    </section>
  );
}
