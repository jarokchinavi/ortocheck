"""Running Orto's ready-made ONNX models with onnxruntime directly (no `optimum`).

`optimum` (and `optimum-onnx`) have no release that works with transformers 5.x, and
transformers 4.x has known vulnerabilities fixed only in 5.x. So Orto loads the published
`.onnx` files itself:

- Only an `.onnx` file and `config.json` are downloaded, at the pinned revision (no pickles,
  no Python code from the model repository, no `trust_remote_code`).
- No export: a model without a published ONNX file is not converted on the fly (the caller
  falls back to PyTorch with safetensors).
- The classes behave like a transformers PyTorch model as far as the pipelines need
  (config, device, dtype, forward -> logits), so the existing pipelines keep working.
"""

from __future__ import annotations

import os
from typing import Any

import torch

from .util import get_logger, lazy_load_dep

LOGGER = get_logger()

# Big ONNX models keep their weights in a second file next to the model ("external data").
# Only these names (derived from the checked model file name) are fetched, at the same pinned
# revision; ONNX Runtime itself refuses data paths outside the model's folder.
EXTERNAL_DATA_SUFFIXES = ("_data", ".data")


class OnnxLoadError(RuntimeError):
    """The ONNX model could not be loaded (callers fall back to PyTorch)."""


# Keyword arguments of from_pretrained that are safe to pass on to the hub download.
_HUB_KWARGS = ("token", "cache_dir", "local_files_only", "force_download")


def _download(repo: str, filename: str, subfolder: str, revision: str | None, **kw) -> str:
    if os.path.isdir(repo):  # a local folder
        path = os.path.join(repo, subfolder or "", filename)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"ONNX model file not found: {path}")
        return path
    hub = lazy_load_dep("huggingface_hub")
    return hub.hf_hub_download(
        repo, filename, subfolder=subfolder or None, revision=revision,
        **{k: v for k, v in kw.items() if k in _HUB_KWARGS},
    )  # fmt: skip


def _fetch_external_data(repo: str, file_name: str, subfolder: str, revision, **kw) -> None:
    """Fetch the model's external-data file if the repository has one (same revision)."""
    if os.path.isdir(repo):
        return  # a local folder: the data file already sits next to the model
    for suffix in EXTERNAL_DATA_SUFFIXES:
        try:
            _download(repo, file_name + suffix, subfolder, revision, **kw)
        except Exception:  # noqa: BLE001,S112,PERF203 (no such file: most have none)
            continue


def _config(repo: str, subfolder: str, revision: str | None, **kw):
    transformers = lazy_load_dep("transformers")
    hub_kw = {k: v for k, v in kw.items() if k in _HUB_KWARGS}
    try:
        return transformers.AutoConfig.from_pretrained(
            repo, subfolder=subfolder, revision=revision, **hub_kw
        )
    except (OSError, ValueError):
        if not subfolder:
            raise
        return transformers.AutoConfig.from_pretrained(repo, revision=revision, **hub_kw)


class _ORTModel(torch.nn.Module):
    """One onnxruntime session plus the model's config (transformers-model look-alike)."""

    arch_suffix = ""
    main_input_name = "input_ids"
    _is_hf_initialized = True

    def __init__(self, session: Any, config: Any) -> None:
        super().__init__()
        self.session = session
        self.config = config
        self.input_names = {i.name for i in session.get_inputs()}
        self.output_names = [o.name for o in session.get_outputs()]
        self.name_or_path = getattr(config, "_name_or_path", "")

    @classmethod
    def from_pretrained(
        cls,
        repo: str,
        *,
        file_name: str = "model.onnx",
        subfolder: str = "",
        revision: str | None = None,
        provider: str = "CPUExecutionProvider",
        export: bool = False,
        **kwargs: Any,
    ) -> _ORTModel:
        if export:
            raise ValueError("Orto does not convert models to ONNX; use a published ONNX file.")
        if not file_name.endswith(".onnx") or "/" in file_name or "\\" in file_name:
            raise ValueError("ONNX file name must be a plain *.onnx name")
        try:
            ort = lazy_load_dep("onnxruntime", "onnxruntime")
            path = _download(repo, file_name, subfolder, revision, **kwargs)
            _fetch_external_data(repo, file_name, subfolder, revision, **kwargs)
            options = ort.SessionOptions()
            providers = [provider] + (
                ["CPUExecutionProvider"] if provider != "CPUExecutionProvider" else []
            )
            session = ort.InferenceSession(path, sess_options=options, providers=providers)
            config = _config(repo, subfolder, revision, **kwargs)
        except Exception as exc:  # noqa: BLE001 (any load problem: caller uses PyTorch)
            raise OnnxLoadError(f"ONNX model could not be loaded ({type(exc).__name__})") from exc
        # Pipelines check the class name against the architectures they know; carry the
        # model's own architecture name (e.g. BertForSequenceClassification) to pass it.
        arch = (getattr(config, "architectures", None) or [""])[0]
        if cls.arch_suffix and arch.isidentifier() and arch.endswith(cls.arch_suffix):
            return type(arch, (cls,), {})(session, config)
        return cls(session, config)

    # --- what transformers pipelines expect from a model --------------------------------

    @property
    def device(self) -> torch.device:
        return torch.device("cpu")  # inputs/outputs go through numpy on the CPU

    @property
    def dtype(self) -> torch.dtype:
        return torch.float32

    def can_generate(self) -> bool:
        return False

    def to(self, *args: Any, **kwargs: Any) -> _ORTModel:  # the session places itself
        return self

    def eval(self) -> _ORTModel:
        return self

    def forward(self, input_ids=None, attention_mask=None, token_type_ids=None, **kwargs):
        feeds: dict[str, Any] = {}
        given = {"input_ids": input_ids, "attention_mask": attention_mask,
                 "token_type_ids": token_type_ids}  # fmt: skip
        for name in self.input_names:
            value = given.get(name)
            if value is None and name == "token_type_ids" and input_ids is not None:
                value = torch.zeros_like(input_ids)
            if value is None:
                raise ValueError(f"ONNX model needs input {name!r}")
            feeds[name] = value.detach().cpu().numpy().astype("int64")
        outputs = self.session.run(None, feeds)
        return self._wrap(dict(zip(self.output_names, outputs)))

    def _wrap(self, outputs: dict[str, Any]):
        modeling_outputs = lazy_load_dep("transformers.modeling_outputs")
        logits = torch.from_numpy(outputs.get("logits", next(iter(outputs.values()))))
        return modeling_outputs.SequenceClassifierOutput(logits=logits)


class ORTModelForSequenceClassification(_ORTModel):
    arch_suffix = "ForSequenceClassification"


class ORTModelForTokenClassification(_ORTModel):
    arch_suffix = "ForTokenClassification"

    def _wrap(self, outputs: dict[str, Any]):
        modeling_outputs = lazy_load_dep("transformers.modeling_outputs")
        logits = torch.from_numpy(outputs.get("logits", next(iter(outputs.values()))))
        return modeling_outputs.TokenClassifierOutput(logits=logits)


class ORTModelForFeatureExtraction(_ORTModel):
    def _wrap(self, outputs: dict[str, Any]):
        modeling_outputs = lazy_load_dep("transformers.modeling_outputs")
        hidden = outputs.get("last_hidden_state", next(iter(outputs.values())))
        return modeling_outputs.BaseModelOutput(last_hidden_state=torch.from_numpy(hidden))
