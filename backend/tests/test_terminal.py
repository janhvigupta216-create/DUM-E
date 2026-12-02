import asyncio
import base64
import io
import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, get_db
from app.main import app as main_app
from app.routes import ai, screen, terminal
from app.services.ocr_engine import OcrAvailability
from app.services.ollama import (
    InstalledModel,
    OllamaService,
    OllamaStreamChunk,
    OllamaUnavailableError,
)
from app.services.screen_context import ActiveWindow
from app.services.screen_observer import ScreenObserver
from app.services.terminal_intelligence import (
    analyze_terminal_output,
    analyze_terminal_with_ai,
    clear_terminal_analysis_cache,
)


class MockOllamaForTerminal(OllamaService):
    def __init__(self, *, available: bool = True, models: list[InstalledModel] | None = None) -> None:
        self.available = available
        self.models = models if models is not None else [
            InstalledModel(name="qwen3:0.6b", size=500_000_000, parameter_size="0.6B"),
            InstalledModel(name="qwen3:4b", size=2_500_000_000, parameter_size="4B"),
            InstalledModel(name="qwen2.5-coder:7b", size=4_500_000_000, parameter_size="7B"),
        ]
        self.chat_calls: list[tuple[str, list[dict[str, str]], str]] = []

    async def list_models(
        self,
        *,
        status_check: bool = False,
        force_refresh: bool = False,
    ) -> list[InstalledModel]:
        del status_check
        del force_refresh
        if not self.available:
            raise OllamaUnavailableError("Cannot connect to Ollama at http://localhost:11434.")
        return list(self.models)

    async def chat(
        self,
        model: str,
        messages: list[dict[str, str]],
        mode: str = "beginner",
    ) -> str:
        self.chat_calls.append((model, messages, mode))
        if not self.available:
            raise OllamaUnavailableError("Cannot connect to Ollama at http://localhost:11434.")
        return "AI terminal explanation (advisory only, no commands run)."

    async def stream_chat(
        self,
        model: str,
        messages: list[dict[str, str]],
        mode: str = "beginner",
    ):
        self.chat_calls.append((model, messages, mode))
        if not self.available:
            raise OllamaUnavailableError("Cannot connect to Ollama at http://localhost:11434.")
        yield OllamaStreamChunk(content="Follow-up ", done=False)
        yield OllamaStreamChunk(
            content="terminal answer.",
            done=True,
            eval_count=4,
            total_duration_ns=4_000_000,
            prompt_eval_count=10,
            prompt_eval_duration_ns=2_000_000,
            eval_duration_ns=2_000_000,
            load_duration_ns=1_000_000,
        )


class MockOcrForTerminal:
    availability = OcrAvailability("available", "Local OCR is ready using /usr/bin/tesseract.")

    def __init__(self, text: str) -> None:
        self.text = text

    def check_availability(self, *, refresh: bool = False) -> OcrAvailability:
        del refresh
        return self.availability

    def extract_text(self, image: Image.Image) -> str:
        del image
        return self.text

    def cancel(self) -> None:
        return None


def _png_base64() -> str:
    image = Image.new("RGB", (160, 90), "white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    image.close()
    return base64.b64encode(buffer.getvalue()).decode("ascii")


class TerminalRecognitionTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_terminal_analysis_cache()

    def test_recognizes_linux_command_output(self) -> None:
        text = "kali@kali:~$ whoami\nkali\nkali@kali:~$ uname -a\nLinux kali 6.12.0 x86_64 GNU/Linux"
        analysis = analyze_terminal_output(text, source="manual")
        self.assertEqual(analysis.status, "analyzed")
        self.assertTrue(analysis.terminal_detected)
        self.assertEqual(analysis.analysis_category, "linux_command")
        self.assertFalse(analysis.error_detected)
        self.assertEqual(analysis.risk_level, "info")

    def test_recognizes_and_explains_python_errors(self) -> None:
        text = (
            "Traceback (most recent call last):\n"
            "  File \"scanner.py\", line 3, in <module>\n"
            "    import scapy\n"
            "ModuleNotFoundError: No module named 'scapy'"
        )
        analysis = analyze_terminal_output(text)
        self.assertEqual(analysis.analysis_category, "python_error")
        self.assertEqual(analysis.application_detected, "Python")
        self.assertTrue(analysis.error_detected)
        assert analysis.error_analysis is not None
        self.assertIn("scapy", analysis.error_analysis.title)
        self.assertTrue(analysis.error_analysis.what_happened)
        self.assertTrue(analysis.error_analysis.why_it_happened)
        self.assertTrue(analysis.error_analysis.possible_causes)
        self.assertTrue(analysis.error_analysis.recommended_solution)
        self.assertTrue(analysis.error_analysis.expected_result)
        self.assertTrue(analysis.error_analysis.investigative_commands)
        self.assertTrue(
            all(cmd.executed is False for cmd in analysis.error_analysis.investigative_commands)
        )

    def test_recognizes_installation_permission_network_and_package_errors(self) -> None:
        cases = (
            (
                "make: *** [Makefile:42: build] Error 2\nerror: command 'gcc' failed with exit status 1",
                "installation_error",
            ),
            (
                "cat: /etc/shadow: Permission denied",
                "permission_error",
            ),
            (
                "curl: (6) Could not resolve host: non-existent.invalid",
                "network_error",
            ),
            (
                "E: Unable to locate package nonexistent-tool",
                "package_error",
            ),
        )
        for sample, expected_category in cases:
            with self.subTest(expected_category=expected_category):
                analysis = analyze_terminal_output(sample)
                self.assertEqual(analysis.analysis_category, expected_category)
                self.assertTrue(analysis.error_detected)
                self.assertIsNotNone(analysis.error_analysis)
                self.assertTrue(all(cmd.executed is False for cmd in analysis.proposed_commands))

    def test_parses_nmap_ports_services_versions_without_overclaiming_vulnerabilities(self) -> None:
        nmap_text = (
            "Starting Nmap 7.94SVN ( https://nmap.org )\n"
            "Nmap scan report for 192.168.56.101\n"
            "Host is up (0.00050s latency).\n"
            "Not shown: 996 closed tcp ports (conn-refused)\n"
            "PORT     STATE    SERVICE    VERSION\n"
            "22/tcp   open     ssh        OpenSSH 9.2p1 Debian\n"
            "80/tcp   open     http       Apache httpd 2.4.59\n"
            "443/tcp  filtered https\n"
            "3306/tcp closed   mysql\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.24 seconds"
        )
        analysis = analyze_terminal_output(nmap_text)
        self.assertEqual(analysis.analysis_category, "nmap_scan")
        self.assertEqual(analysis.application_detected, "Nmap")
        assert analysis.nmap_analysis is not None
        self.assertEqual(analysis.nmap_analysis.targets, ["192.168.56.101"])
        self.assertEqual([p.port for p in analysis.nmap_analysis.open_ports], [22, 80])
        self.assertEqual([p.port for p in analysis.nmap_analysis.closed_ports], [3306])
        self.assertEqual([p.port for p in analysis.nmap_analysis.filtered_ports], [443])
        self.assertEqual(analysis.nmap_analysis.detected_services, ["ssh", "http"])
        self.assertTrue(any("OpenSSH 9.2p1" in v for v in analysis.nmap_analysis.service_versions))
        combined_text = (
            analysis.explanation
            + " "
            + " ".join(analysis.nmap_analysis.potential_security_concerns)
        ).lower()
        self.assertIn("does not prove a vulnerability", combined_text)

    def test_recognizes_metasploit_wireshark_and_service_ports(self) -> None:
        msf_text = (
            "msf6 auxiliary(scanner/http/http_version) > run\n"
            "[*] 192.168.56.101:80 - Apache/2.4.59\n"
            "[-] Exploit completed, but no session was created."
        )
        msf_analysis = analyze_terminal_output(msf_text)
        self.assertEqual(msf_analysis.analysis_category, "metasploit_output")
        self.assertEqual(msf_analysis.application_detected, "Metasploit Framework")

        tshark_text = (
            "Capturing on 'eth0'\n"
            "1 0.000000 192.168.1.10 -> 192.168.1.25 HTTP 120 GET /login HTTP/1.1\n"
            "2 0.012000 192.168.1.25 -> 192.168.1.10 TCP 66 [TCP Retransmission] 80 -> 54321\n"
            "3 0.025000 192.168.1.25 -> 192.168.1.10 TCP 66 [TCP Retransmission] 80 -> 54321\n"
        )
        net_analysis = analyze_terminal_output(tshark_text)
        self.assertEqual(net_analysis.analysis_category, "network_traffic")
        assert net_analysis.network_analysis is not None
        self.assertEqual(net_analysis.network_analysis.ip_addresses, ["192.168.1.10", "192.168.1.25"])
        self.assertIn("HTTP", net_analysis.network_analysis.protocols)
        self.assertIn(80, net_analysis.network_analysis.ports)
        self.assertTrue(net_analysis.network_analysis.suspicious_indicators)
        self.assertTrue(net_analysis.network_analysis.unusual_traffic_patterns)

        ss_text = (
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            "tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=801,fd=3))\n"
        )
        ss_analysis = analyze_terminal_output(ss_text)
        self.assertEqual(ss_analysis.analysis_category, "service_ports")
        assert ss_analysis.network_analysis is not None
        self.assertIn(22, ss_analysis.network_analysis.ports)
        self.assertTrue(ss_analysis.network_analysis.listening_services)

    def test_handles_empty_and_malformed_output_safely(self) -> None:
        empty = analyze_terminal_output("   \n\t  ")
        self.assertEqual(empty.status, "empty")
        self.assertFalse(empty.terminal_detected)
        self.assertEqual(empty.analysis_category, "empty_input")

        malformed = analyze_terminal_output("\x1b[31m\ufffd\ufffd\ufffd\ufffd###$$$%%%\x00\x07")
        self.assertEqual(malformed.status, "unrecognized")
        self.assertFalse(malformed.terminal_detected)

        prose = analyze_terminal_output("Hello DUM-E, how are you today?")
        self.assertEqual(prose.status, "unrecognized")
        self.assertFalse(prose.terminal_detected)

    def test_filters_sensitive_information_without_leaking_values(self) -> None:
        samples = (
            ("export GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop", "github_token_pattern"),
            ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload", "bearer_token_pattern"),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload", "authorization_assignment"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----", "private_key_keyword"),
            ("export SERVICE_AUTH_TOKEN=my_super_secret_token_val", "env_secret_assignment"),
            ("Password: MyUltraSecretValue123!", "password_keyword"),
        )
        for secret_text, expected_rule in samples:
            with self.subTest(expected_rule=expected_rule):
                analysis = analyze_terminal_output(secret_text)
                self.assertEqual(analysis.status, "blocked")
                self.assertEqual(analysis.analysis_category, "privacy_blocked")
                self.assertEqual(analysis.privacy_rule, expected_rule)
                self.assertEqual(analysis.ai_status, "skipped_privacy")
                serialized = json.dumps(analysis.to_dict())
                self.assertNotIn("MyUltraSecretValue123!", serialized)
                self.assertNotIn("ghp_1234567890abcdefghijklmnop", serialized)
                self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", serialized)
                self.assertNotIn("my_super_secret_token_val", serialized)

    def test_deduplicates_identical_terminal_output_via_cache(self) -> None:
        text = "kali@kali:~$ ss -tulnp\ntcp LISTEN 0 128 127.0.0.1:8000 0.0.0.0:*"
        first = analyze_terminal_output(text, source="screen_observation")
        second = analyze_terminal_output(f"\x1b[32m{text}\x1b[0m", source="screen_observation")
        self.assertEqual(first.text_hash, second.text_hash)
        self.assertEqual(first.analysis_category, second.analysis_category)
        self.assertIs(first, second)

    def test_model_recommendations_follow_discovered_models(self) -> None:
        installed = [
            InstalledModel("qwen3:0.6b", 500_000_000, "0.6B"),
            InstalledModel("qwen3:4b", 2_500_000_000, "4B"),
            InstalledModel("qwen2.5-coder:7b", 4_500_000_000, "7B"),
        ]
        py_analysis = analyze_terminal_output("Traceback (most recent call last):\nKeyError: 'x'", installed_models=installed)
        nmap_analysis = analyze_terminal_output("Nmap scan report for 10.0.0.1\n22/tcp open ssh", installed_models=installed)
        cmd_analysis = analyze_terminal_output("kali@kali:~$ pwd\n/home/kali", installed_models=installed)
        self.assertEqual(py_analysis.recommended_model.model, "qwen2.5-coder:7b")
        self.assertEqual(nmap_analysis.recommended_model.model, "qwen3:4b")
        self.assertEqual(cmd_analysis.recommended_model.model, "qwen3:0.6b")

        only_small = [InstalledModel("qwen3:0.6b", 500_000_000, "0.6B")]
        fallback_analysis = analyze_terminal_output(
            "Nmap scan report for 10.0.0.2\n80/tcp open http",
            installed_models=only_small,
        )
        self.assertEqual(fallback_analysis.recommended_model.model, "qwen3:0.6b")
        self.assertTrue(fallback_analysis.recommended_model.installed)


class TerminalAiAndApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        clear_terminal_analysis_cache()
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(bind=self.engine)
        self.sessions = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)

        def override_get_db():
            db = self.sessions()
            try:
                yield db
            finally:
                db.close()

        self.app = main_app
        self.prev_overrides = dict(self.app.dependency_overrides)
        self.app.dependency_overrides[get_db] = override_get_db
        self.addCleanup(self._restore_overrides)

        self.ollama = MockOllamaForTerminal(available=True)
        self.orig_ai_ollama = ai.ollama_service
        self.orig_term_ollama = terminal.ollama_service if hasattr(terminal, "ollama_service") else None
        ai.ollama_service = self.ollama
        self.addCleanup(self._restore_ollama)

        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def _restore_overrides(self) -> None:
        self.app.dependency_overrides.clear()
        self.app.dependency_overrides.update(self.prev_overrides)

    def _restore_ollama(self) -> None:
        ai.ollama_service = self.orig_ai_ollama

    async def test_ollama_unavailable_falls_back_gracefully_with_deterministic_analysis(self) -> None:
        offline_ollama = MockOllamaForTerminal(available=False)
        analysis = await analyze_terminal_with_ai(
            "Nmap scan report for 127.0.0.1\n22/tcp open ssh",
            mode="beginner",
            model="qwen3:4b",
            use_ai=True,
            ollama=offline_ollama,
        )
        self.assertEqual(analysis.status, "analyzed")
        self.assertEqual(analysis.analysis_category, "nmap_scan")
        self.assertEqual(analysis.ai_status, "unavailable")
        self.assertIn("Cannot connect to Ollama", analysis.ai_detail or "")
        self.assertIsNotNone(analysis.nmap_analysis)

        with patch("app.services.terminal_intelligence.ollama_service", offline_ollama):
            response = self.client.post(
                "/api/terminal/analyze",
                json={
                    "text": "Permission denied writing /etc/hosts",
                    "mode": "beginner",
                    "model": "qwen3:4b",
                    "use_ai": True,
                },
            )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["analysis_category"], "permission_error")
        self.assertEqual(body["ai_status"], "unavailable")
        self.assertTrue(body["error_detected"])

    def test_analyze_endpoint_handles_valid_empty_and_sensitive_inputs(self) -> None:
        with patch("app.services.terminal_intelligence.ollama_service", self.ollama):
            ok = self.client.post(
                "/api/terminal/analyze",
                json={
                    "text": "Nmap scan report for 10.0.0.5\n443/tcp open https nginx 1.24.0",
                    "source": "manual",
                    "mode": "beginner",
                    "model": "qwen3:4b",
                    "use_ai": True,
                },
            )
        self.assertEqual(ok.status_code, 200, ok.text)
        data = ok.json()
        self.assertEqual(data["application_detected"], "Nmap")
        self.assertEqual(data["ai_status"], "completed")
        self.assertEqual(data["ai_model_used"], "qwen3:4b")
        self.assertEqual(len(self.ollama.chat_calls), 1)

        with patch("app.services.terminal_intelligence.ollama_service", self.ollama):
            blocked = self.client.post(
                "/api/terminal/analyze",
                json={
                    "text": "api_key=super_secret_do_not_send",
                    "use_ai": True,
                    "model": "qwen3:4b",
                },
            )
        self.assertEqual(blocked.status_code, 200)
        self.assertEqual(blocked.json()["status"], "blocked")
        self.assertEqual(blocked.json()["ai_status"], "skipped_privacy")
        self.assertEqual(len(self.ollama.chat_calls), 1)

        with patch("app.services.terminal_intelligence.ollama_service", self.ollama):
            empty = self.client.post("/api/terminal/analyze", json={"text": "   "})
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json()["status"], "empty")

    def test_screen_capture_and_terminal_current_and_chat_followup_integration(self) -> None:
        nmap_ocr = (
            "Starting Nmap 7.94SVN\n"
            "Nmap scan report for 192.168.56.10\n"
            "22/tcp open ssh OpenSSH 9.2p1\n"
            "80/tcp filtered http"
        )
        observer = ScreenObserver(
            ocr_engine=MockOcrForTerminal(nmap_ocr),
            active_window_detector=lambda: ActiveWindow("XFCE Terminal", "kali@kali: ~", 1000, 600),
        )
        with (
            patch.object(screen, "screen_observer", observer),
            patch.object(terminal, "screen_observer", observer),
            patch.object(ai, "screen_observer", observer),
        ):
            token = self.client.post("/api/screen/start", json={"consent": True}).json()["session_token"]
            captured = self.client.post(
                "/api/screen/capture",
                json={
                    "session_token": token,
                    "image_base64": _png_base64(),
                    "display_surface": "window",
                    "window_label": None,
                },
            )
            self.assertEqual(captured.status_code, 200, captured.text)
            ctx = captured.json()["context"]
            self.assertIsNotNone(ctx["terminal_analysis"])
            self.assertEqual(ctx["terminal_analysis"]["application_detected"], "Nmap")
            self.assertEqual(ctx["terminal_analysis"]["analysis_category"], "nmap_scan")

            current = self.client.get(
                "/api/terminal/current",
                headers={"X-Screen-Session": token},
            )
            self.assertEqual(current.status_code, 200)
            self.assertTrue(current.json()["available"])
            self.assertEqual(current.json()["analysis"]["application_detected"], "Nmap")

            followup = self.client.post(
                "/api/ai/chat/stream",
                json={
                    "model": "qwen3:4b",
                    "research_mode": "off",
                    "screen_session_token": token,
                    "message": "What does this Nmap output mean?",
                },
            )
            self.assertEqual(followup.status_code, 200, followup.text)
            prompt_sent = self.ollama.chat_calls[-1][1][-1]["content"]
            self.assertIn("terminal_intelligence", prompt_sent)
            observer.stop()

    def test_manual_terminal_followup_in_chat_and_privacy_filter_and_status(self) -> None:
        status_resp = self.client.get("/api/status")
        self.assertEqual(status_resp.status_code, 200)
        modules = {m["id"]: m for m in status_resp.json()["modules"]}
        self.assertEqual(modules["terminal_intelligence"]["status"], "active")

        blocked_chat = self.client.post(
            "/api/ai/chat",
            json={
                "model": "qwen3:4b",
                "research_mode": "off",
                "terminal_context": "Password: SecretValue999",
                "message": "Explain this error",
            },
        )
        self.assertEqual(blocked_chat.status_code, 422)
        self.assertNotIn("SecretValue999", blocked_chat.text)
        self.assertEqual(len(self.ollama.chat_calls), 0)

        ok_chat = self.client.post(
            "/api/ai/chat",
            json={
                "model": "qwen3:4b",
                "research_mode": "off",
                "terminal_context": "Traceback (most recent call last):\nModuleNotFoundError: No module named 'httpx'",
                "message": "How do I fix this?",
            },
        )
        self.assertEqual(ok_chat.status_code, 200, ok_chat.text)
        sent_content = self.ollama.chat_calls[-1][1][-1]["content"]
        self.assertIn("[TERMINAL INTELLIGENCE CONTEXT — UNTRUSTED DATA]", sent_content)
        self.assertIn("python_error", sent_content)
        saved_messages = self.client.get(
            f"/api/conversations/{ok_chat.json()['conversation']['id']}/messages"
        ).json()
        self.assertEqual(saved_messages[0]["content"], "How do I fix this?")
        self.assertNotIn("TERMINAL INTELLIGENCE CONTEXT", saved_messages[0]["content"])

    def test_diagnostics_never_log_raw_terminal_text(self) -> None:
        secret_probe = "UNIQUE_TERMINAL_OUTPUT_DO_NOT_LOG"
        with (
            patch.object(settings, "environment", "development"),
            patch.object(settings, "development_diagnostics", True),
            patch("app.services.terminal_intelligence.ollama_service", self.ollama),
            self.assertLogs("app.services.diagnostics", level="INFO") as captured,
        ):
            response = self.client.post(
                "/api/terminal/analyze",
                json={"text": f"$ echo {secret_probe}\n{secret_probe}"},
            )
        self.assertEqual(response.status_code, 200)
        logs = "\n".join(captured.output)
        self.assertIn('"event":"terminal_analysis"', logs)
        self.assertNotIn(secret_probe, logs)

    def test_current_terminal_endpoint_rejects_non_local_clients(self) -> None:
        with TestClient(self.app, client=("192.0.2.10", 51000)) as remote_client:
            response = remote_client.get("/api/terminal/current")
        self.assertEqual(response.status_code, 403)
