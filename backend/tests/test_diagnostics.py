import json
import unittest
from unittest.mock import patch

import httpx

from app.config import settings
from app.services.diagnostics import (
    log_development_diagnostic,
    safe_diagnostic_window_title,
)
from app.services.ollama import OllamaService


class DevelopmentDiagnosticsTests(unittest.TestCase):
    def test_diagnostics_are_off_unless_development_and_explicitly_enabled(self) -> None:
        for environment, enabled in (
            ("production", True),
            ("development", False),
        ):
            with self.subTest(environment=environment, enabled=enabled):
                with (
                    patch.object(settings, "environment", environment),
                    patch.object(settings, "development_diagnostics", enabled),
                    self.assertNoLogs("app.services.diagnostics", level="INFO"),
                ):
                    log_development_diagnostic("test_event", model="qwen3:4b")

    def test_diagnostics_allowlist_and_redact_private_titles(self) -> None:
        with (
            patch.object(settings, "environment", "development"),
            patch.object(settings, "development_diagnostics", True),
            self.assertLogs("app.services.diagnostics", level="INFO") as captured,
        ):
            log_development_diagnostic(
                "screen_analysis",
                active_window_title="/home/kali/private-report.pdf",
                ocr_characters=42,
                application="XFCE Terminal",
                ocr_text="must not be logged",
                prompt="must not be logged",
                response="must not be logged",
                api_key="must not be logged",
            )

        payload = json.loads(captured.records[0].getMessage().split(" ", 1)[1])
        self.assertEqual(payload["active_window_title"], "[redacted]")
        self.assertEqual(payload["ocr_characters"], 42)
        self.assertEqual(payload["application"], "XFCE Terminal")
        for private_value in ("private-report", "must not be logged"):
            self.assertNotIn(private_value, captured.output[0])

    def test_non_private_terminal_title_is_preserved(self) -> None:
        self.assertEqual(
            safe_diagnostic_window_title("kali@kali: ~"),
            "kali@kali: ~",
        )
        self.assertEqual(
            safe_diagnostic_window_title("Password Manager"),
            "[redacted]",
        )

    def test_ollama_payload_diagnostic_checks_context_without_logging_screen_text(self) -> None:
        screen_text = "PRIVATE_VISIBLE_TERMINAL_OUTPUT"
        context_json = json.dumps(
            {
                "active_application": "XFCE Terminal",
                "application_type": "terminal",
                "screen_dimensions": {"width": 1200, "height": 700},
                "visible_text": screen_text,
            }
        )
        payload = {
            "model": "qwen3:4b",
            "stream": True,
            "messages": [
                {"role": "system", "content": "System prompt"},
                {
                    "role": "user",
                    "content": (
                        "[SCREEN CONTEXT DATA — JSON]\n"
                        f"{context_json}\n"
                        "[END SCREEN CONTEXT DATA]\n"
                        "User question: What is visible?"
                    ),
                },
            ],
        }

        with (
            patch.object(settings, "environment", "development"),
            patch.object(settings, "development_diagnostics", True),
            self.assertLogs("app.services.diagnostics", level="INFO") as captured,
        ):
            OllamaService._log_chat_payload_diagnostic(payload)

        self.assertNotIn(screen_text, captured.output[0])
        diagnostic = json.loads(captured.records[0].getMessage().split(" ", 1)[1])
        self.assertTrue(diagnostic["context_attached"])
        self.assertTrue(diagnostic["screen_context_json_valid"])
        self.assertTrue(diagnostic["ocr_text_included"])
        self.assertTrue(diagnostic["application_metadata_included"])
        self.assertEqual(diagnostic["ocr_characters"], len(screen_text))
        self.assertEqual(diagnostic["screenshot_width"], 1200)
        self.assertEqual(diagnostic["screenshot_height"], 700)
        self.assertTrue(diagnostic["system_prompt_included"])
        self.assertTrue(diagnostic["streaming"])

    def test_ollama_payload_diagnostic_marks_invalid_context_json(self) -> None:
        with (
            patch.object(settings, "environment", "development"),
            patch.object(settings, "development_diagnostics", True),
            self.assertLogs("app.services.diagnostics", level="INFO") as captured,
        ):
            OllamaService._log_chat_payload_diagnostic(
                {
                    "model": "qwen3:4b",
                    "stream": False,
                    "messages": [
                        {"role": "user", "content": "[SCREEN CONTEXT DATA — JSON]\n{bad json"},
                    ],
                }
            )

        diagnostic = json.loads(captured.records[0].getMessage().split(" ", 1)[1])
        self.assertTrue(diagnostic["context_attached"])
        self.assertFalse(diagnostic["screen_context_json_valid"])
        self.assertFalse(diagnostic["ocr_text_included"])
        self.assertFalse(diagnostic["application_metadata_included"])


class OllamaRequestDiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    async def test_chat_logs_metadata_from_the_payload_sent_to_ollama(self) -> None:
        screen_text = "PRIVATE_VISIBLE_TEXT"
        request_payload: dict[str, object] = {}

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal request_payload
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"model": "qwen3:4b"}]})
            request_payload = json.loads(request.content)
            return httpx.Response(200, json={"message": {"content": "Screen understood."}})

        service = OllamaService(
            base_url="http://ollama.test",
            transport=httpx.MockTransport(handler),
        )
        context = json.dumps(
            {
                "active_application": "XFCE Terminal",
                "application_type": "terminal",
                "screen_dimensions": {"width": 1200, "height": 700},
                "visible_text": screen_text,
            }
        )

        try:
            with (
                patch.object(settings, "environment", "development"),
                patch.object(settings, "development_diagnostics", True),
                self.assertLogs("app.services.diagnostics", level="INFO") as captured,
            ):
                response = await service.chat(
                    "qwen3:4b",
                    [
                        {
                            "role": "user",
                            "content": (
                                "[SCREEN CONTEXT DATA — JSON]\n"
                                f"{context}\n"
                                "[END SCREEN CONTEXT DATA]\n"
                                "User question: What is visible?"
                            ),
                        },
                    ],
                )
        finally:
            await service.aclose()

        self.assertEqual(response, "Screen understood.")
        sent_messages = request_payload["messages"]
        self.assertIn(screen_text, sent_messages[-1]["content"])
        self.assertNotIn(screen_text, captured.output[0])
        diagnostic = json.loads(captured.records[0].getMessage().split(" ", 1)[1])
        self.assertEqual(diagnostic["event"], "ollama_payload")
        self.assertTrue(diagnostic["context_attached"])
        self.assertTrue(diagnostic["screen_context_json_valid"])
        self.assertTrue(diagnostic["ocr_text_included"])
        self.assertEqual(diagnostic["ocr_characters"], len(screen_text))


if __name__ == "__main__":
    unittest.main()
