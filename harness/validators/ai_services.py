"""Services around language models and what tells that one answers without a login (P32; validators.service_exposure.ai_services, off).

Each has one question, a GET that the service refuses where a login is set and that runs no model and opens no notebook, document or
collection. Its answer names the service by its own form; what stands in it (names of models, of collections) is not kept.

`by_design`: that it answers is an observation. Either people open such a service to everybody on purpose (Gradio, a demo above all),
or no source at hand said that a login would refuse the question (LM Studio, Qdrant). For the others that was read in the
product's own source or tried on it: Jupyter, MLflow, Ray (its token covers all but a short list, which /api/version is not on),
Weaviate (all but two addresses are refused while anonymous access is off), vLLM and Chroma. Ollama has no login of its own, so an
answer means that nothing stands in front of it; Open WebUI's settings say themselves whether people have to sign in.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class AiService:
    name: str
    ports: tuple[int, ...]
    path: str
    fits: Callable[[dict], bool]
    status: int = 200
    by_design: bool = False
    shows: str = ""             # said in the evidence, where the answer is not a read of its data


def _models(doc: dict, extra: Callable[[dict], bool]) -> bool:
    data = doc.get("data")
    return doc.get("object") == "list" and isinstance(data, list) and any(
        isinstance(m, dict) and isinstance(m.get("id"), str) and m.get("object") == "model" and extra(m) for m in data)


def _ollama(doc: dict) -> bool:
    models = doc.get("models")
    return isinstance(models, list) and any(isinstance(m, dict) and isinstance(m.get("digest"), str) and "modified_at" in m for m in models)


def _webui(doc: dict) -> bool:
    """Its settings are public; one of them says that nobody has to sign in."""
    features = doc.get("features")
    return isinstance(doc.get("version"), str) and isinstance(doc.get("oauth"), dict) and isinstance(features, dict) and features.get("auth") is False


def _qdrant(doc: dict) -> bool:
    result = doc.get("result")
    return doc.get("status") == "ok" and "time" in doc and isinstance(result, dict) and isinstance(result.get("collections"), list)


AI_SERVICES: tuple[AiService, ...] = (
    AiService("Ollama", (11434,), "/api/tags", _ollama),
    AiService("vLLM", (8000,), "/v1/models", lambda d: _models(d, lambda m: m.get("owned_by") == "vllm" or "max_model_len" in m)),
    AiService("LM Studio", (1234,), "/api/v0/models", lambda d: _models(d, lambda m: "quantization" in m and "state" in m), by_design=True),
    AiService("Open WebUI", (3000, 8080), "/api/config", _webui, shows="its public settings say that sign-in is switched off"),
    AiService("Jupyter", (8888,), "/api/kernelspecs", lambda d: isinstance(d.get("default"), str) and isinstance(d.get("kernelspecs"), dict)),
    # An experiment that does not exist: with a login set the server asks for it first.
    AiService("MLflow", (5000,), "/api/2.0/mlflow/experiments/get?experiment_id=999999999999",
              lambda d: d.get("error_code") == "RESOURCE_DOES_NOT_EXIST", status=404, shows="it looked for an experiment that does not exist"),
    AiService("Ray", (8265,), "/api/version", lambda d: isinstance(d.get("ray_version"), str) and isinstance(d.get("ray_commit"), str)),
    AiService("Gradio", (7860,), "/config", lambda d: isinstance(d.get("components"), list) and isinstance(d.get("dependencies"), list)
              and isinstance(d.get("version"), str), by_design=True),
    AiService("Qdrant", (6333,), "/collections", _qdrant, by_design=True),
    AiService("Weaviate", (8080,), "/v1/meta", lambda d: isinstance(d.get("hostname"), str) and isinstance(d.get("version"), str) and "modules" in d),
    AiService("Chroma", (8000,), "/api/v2/auth/identity", lambda d: isinstance(d.get("tenant"), str) and isinstance(d.get("databases"), list)
              and "user_id" in d),
)
AI_PORTS: tuple[int, ...] = tuple(dict.fromkeys(port for service in AI_SERVICES for port in service.ports))

__all__ = ["AI_PORTS", "AI_SERVICES", "AiService"]
