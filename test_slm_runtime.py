"""Focused tests for the local SLM CPU-concurrency boundary."""

import unittest
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from services import slm_client
from services.slm_explanation import build_explanation_context, validate_slm_output


def phishing_context():
    return build_explanation_context(
        is_phishing=True,
        risk_score=0.95,
        intent="solicitar_credenciales",
        evidence=[{
            "evidence_id": "rule.credential_request",
            "text": "Se detectó un pedido de credenciales.",
            "source": "observed_signal",
        }],
    )


class SlmRuntimeTests(unittest.TestCase):
    def test_busy_generation_uses_fallback_without_initializing_model(self):
        self.assertTrue(slm_client._slm_inference_lock.acquire(blocking=False))
        try:
            with patch.object(
                slm_client, "get_slm_instance", side_effect=AssertionError("must not initialize while busy")
            ):
                result = slm_client.generate_slm_explanation(object())
        finally:
            slm_client._slm_inference_lock.release()

        self.assertIsNone(result)

    def test_selection_uses_server_text_and_bounded_token_count(self):
        raw = '{"evidence_ids":["rule.credential_request"],"action_codes":["do_not_click"]}'

        def stream(**kwargs):
            yield {"choices": [{"delta": {"content": raw[:35]}}]}
            yield {"choices": [{"delta": {"content": raw[35:]}}]}
            yield {"choices": [{"delta": {}}]}

        provider = SimpleNamespace(create_chat_completion=stream)
        context = phishing_context()
        with patch.object(
            slm_client, "get_slm_instance", return_value=provider
        ), patch.object(provider, "create_chat_completion", wraps=provider.create_chat_completion) as completion:
            result = slm_client.generate_slm_explanation(context)

        self.assertEqual(completion.call_args.kwargs["max_tokens"], 160)
        self.assertTrue(completion.call_args.kwargs["stream"])
        schema = completion.call_args.kwargs["response_format"]["schema"]
        self.assertEqual(schema["properties"]["evidence_ids"]["items"]["enum"], ["rule.credential_request"])
        self.assertNotIn("no_action_needed", schema["properties"]["action_codes"]["items"]["enum"])
        self.assertEqual(validate_slm_output(result, context).reasons[0].text, context.evidence[0].text)

    def test_timed_out_request_does_not_free_worker_before_native_call_exits(self):
        started, unblock = Event(), Event()

        def stall(**kwargs):
            started.set()
            unblock.wait(timeout=2)
            yield {"choices": [{"delta": {"content": "{}"}}]}

        context = phishing_context()
        provider = SimpleNamespace(create_chat_completion=stall)
        with patch.object(
            slm_client, "get_slm_instance", return_value=provider
        ) as instance, patch.object(slm_client, "SLM_TIME_BUDGET_SECONDS", 0.1):
            try:
                self.assertIsNone(slm_client.generate_slm_explanation(context))
                self.assertTrue(started.is_set())
                self.assertIsNone(slm_client.generate_slm_explanation(context))
                instance.assert_called_once()
            finally:
                unblock.set()
                self.assertTrue(slm_client._slm_inference_lock.acquire(timeout=2))
                slm_client._slm_inference_lock.release()

    def test_runtime_status_exposes_single_generation_bound(self):
        status = slm_client.slm_runtime_status()
        self.assertEqual(status["max_concurrent_generations"], 1)
        self.assertIn("model_file_exists", status)
        self.assertIn("loaded", status)


if __name__ == "__main__":
    unittest.main()
