import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import closing
from threading import BoundedSemaphore, Lock
from typing import Any

from services.slm_explanation import (
    SLMExplanationContext,
    SLMExplanationValidationError,
    build_slm_selection_messages,
    render_slm_selection,
    slm_selection_schema,
)

logger = logging.getLogger(__name__)

DEFAULT_MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "model",
    "qwen2.5-3b-instruct-q4_k_m.gguf",
)
MODEL_PATH = os.getenv("SLM_MODEL_LOCAL_PATH", DEFAULT_MODEL_PATH)
SLM_TIME_BUDGET_SECONDS = 12.0
SLM_MAX_TOKENS = 160

_slm_instance = None
_slm_initialization_lock = Lock()
# A single llama.cpp instance is not a safe target for parallel generation. Keep
# this process-level bound at one; run more ECS tasks to scale throughput.
_slm_inference_lock = BoundedSemaphore(value=1)
_slm_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="slm")


def get_slm_instance():
    """Initialize and cache the local model once per application process."""
    global _slm_instance
    if _slm_instance is not None:
        return _slm_instance

    with _slm_initialization_lock:
        if _slm_instance is not None:
            return _slm_instance
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(f"SLM GGUF model was not found at {MODEL_PATH}")

        try:
            from llama_cpp import Llama

            _slm_instance = Llama(
                model_path=MODEL_PATH,
                n_ctx=int(os.getenv("SLM_CONTEXT_TOKENS", "2048")),
                n_gpu_layers=0,
                n_threads=int(os.getenv("SLM_THREADS", "4")),
                verbose=False,
            )
        except ImportError as error:
            raise ImportError("llama-cpp-python is required for SLM inference") from error
    return _slm_instance


def is_slm_loaded() -> bool:
    return _slm_instance is not None


def slm_runtime_status() -> dict[str, Any]:
    """Expose readiness facts without loading the model as a health-check side effect."""
    return {
        "model_path": MODEL_PATH,
        "model_file_exists": os.path.exists(MODEL_PATH),
        "loaded": is_slm_loaded(),
        "max_concurrent_generations": 1,
    }


def generate_slm_explanation(context: SLMExplanationContext) -> str | None:
    """Return a rendered explanation within the deadline or let the API use fallback."""
    deadline = time.monotonic() + SLM_TIME_BUDGET_SECONDS
    if not _slm_inference_lock.acquire(blocking=False):
        logger.warning("SLM is busy; returning deterministic fallback without queuing inference.")
        return None

    try:
        future = _slm_executor.submit(_generate_selection, context, deadline)
    except RuntimeError:
        _slm_inference_lock.release()
        return None

    try:
        return future.result(timeout=max(0, deadline - time.monotonic()))
    except TimeoutError:
        # The worker retains the semaphore until llama.cpp actually exits.
        logger.warning("SLM exceeded the %.1fs response budget; using fallback.", SLM_TIME_BUDGET_SECONDS)
        return None


def _generate_selection(context: SLMExplanationContext, deadline: float) -> str | None:
    try:
        llm = get_slm_instance()
        if time.monotonic() >= deadline:
            return None
        completion = llm.create_chat_completion(
            messages=build_slm_selection_messages(context),
            temperature=0.0,
            max_tokens=SLM_MAX_TOKENS,
            response_format={"type": "json_object", "schema": slm_selection_schema(context)},
            stream=True,
        )
        parts = []
        with closing(completion) as chunks:
            for chunk in chunks:
                if time.monotonic() >= deadline:
                    return None
                parts.append(chunk["choices"][0]["delta"].get("content") or "")
        return render_slm_selection("".join(parts), context).model_dump_json()
    except SLMExplanationValidationError as error:
        logger.warning("SLM selection rejected (%s); using fallback.", error.category)
        return None
    except Exception as error:
        logger.warning("SLM generation failed (%s); using fallback.", type(error).__name__)
        return None
    finally:
        _slm_inference_lock.release()
