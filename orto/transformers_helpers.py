from __future__ import annotations

import importlib
from functools import lru_cache
from typing import Literal, get_args

from .exception import OrtoValidationError
from .model import Model
from .util import device, get_logger, lazy_load_dep

LOGGER = get_logger()


def get_tokenizer(model: Model):
    """
    This function loads a tokenizer given a model identifier and caches it.
    Subsequent calls with the same model_identifier will return the cached tokenizer.

    Args:
        model (Model): The model to load the tokenizer for.
    """
    transformers = lazy_load_dep("transformers")
    tokenizer = transformers.AutoTokenizer.from_pretrained(
        model.path, revision=model.revision, **model.tokenizer_kwargs
    )
    return tokenizer


@lru_cache(maxsize=None)  # Unbounded cache
def is_onnx_supported() -> bool:
    is_supported = importlib.util.find_spec("onnxruntime") is not None  # type: ignore
    if not is_supported:
        LOGGER.warning(
            "ONNX Runtime is not available. "
            "Please install it: "
            "`pip install orto[onnxruntime]` for CPU or "
            "`pip install orto[onnxruntime-gpu]` for GPU to enable ONNX Runtime optimizations."
        )

    return is_supported


def onnx_provider() -> str:
    return "CUDAExecutionProvider" if device().type == "cuda" else "CPUExecutionProvider"


def _pick_onnx(model: Model, use_onnx: bool) -> bool:
    """True when the ONNX version is wanted and can be used; else warn and use PyTorch."""
    if use_onnx and is_onnx_supported() is False:
        LOGGER.warning("ONNX is not supported on this machine. Using PyTorch instead of ONNX.")
        return False

    if use_onnx and model.onnx_path is None:
        LOGGER.warning("This model has no published ONNX file. Using PyTorch instead of ONNX.")
        return False

    return use_onnx


def _load_tokenizer_and_model(
    model: Model, use_onnx: bool, onnx_class: str, auto_class: str, what: str
):
    """The ONNX model if wanted and loadable (Orto's own onnxruntime loader, no optimum: it has
    no release for transformers 5.x; only published ONNX files are used, never exported here),
    else the PyTorch one."""
    tf_tokenizer = get_tokenizer(model)
    transformers = lazy_load_dep("transformers")

    if _pick_onnx(model, use_onnx):
        from . import onnx_models

        try:
            tf_model = getattr(onnx_models, onnx_class).from_pretrained(
                model.onnx_path,
                file_name=model.onnx_filename,
                subfolder=model.onnx_subfolder,
                revision=model.onnx_revision,
                provider=onnx_provider(),
                **model.kwargs,
            )
            LOGGER.debug(f"Initialized {what} ONNX model", model=model, device=device())
            return tf_tokenizer, tf_model
        except onnx_models.OnnxLoadError as exc:
            LOGGER.warning(
                "ONNX model could not be loaded. Using PyTorch instead of ONNX.", error=str(exc)
            )

    tf_model = getattr(transformers, auto_class).from_pretrained(
        model.path,
        subfolder=model.subfolder,
        revision=model.revision,
        **model.kwargs,
    )
    LOGGER.debug(f"Initialized {what} model", model=model, device=device())

    return tf_tokenizer, tf_model


def get_tokenizer_and_model_for_classification(
    model: Model,
    use_onnx: bool = False,
):
    """
    This function loads a tokenizer and model given a model identifier and caches them.
    Subsequent calls with the same model_identifier will return the cached tokenizer.

    Args:
        model (str): The model identifier to load the tokenizer and model for.
        use_onnx (bool): Whether to use the ONNX version of the model. Defaults to False.
    """
    return _load_tokenizer_and_model(
        model,
        use_onnx,
        "ORTModelForSequenceClassification",
        "AutoModelForSequenceClassification",
        "classification",
    )


def get_tokenizer_and_model_for_ner(
    model: Model,
    use_onnx: bool = False,
):
    """Same as get_tokenizer_and_model_for_classification, for a token-classification (NER) model."""
    return _load_tokenizer_and_model(
        model, use_onnx, "ORTModelForTokenClassification", "AutoModelForTokenClassification", "NER"
    )


ClassificationTask = Literal["text-classification", "zero-shot-classification"]


def pipeline(
    task: str,
    model,
    tokenizer,
    **kwargs,
):
    if task not in get_args(ClassificationTask):
        raise OrtoValidationError(f"Invalid task. Must be one of {ClassificationTask}")

    if kwargs.get("max_length", None) is None:
        kwargs["max_length"] = tokenizer.model_max_length

    transformers = lazy_load_dep("transformers")
    return transformers.pipeline(
        task,
        model=model,
        tokenizer=tokenizer,
        **kwargs,
    )


def build_text_classifier(model: Model, use_onnx: bool):
    """The text-classification pipeline every classifier scanner builds the same way."""
    tf_tokenizer, tf_model = get_tokenizer_and_model_for_classification(model, use_onnx)
    return pipeline(
        task="text-classification",
        model=tf_model,
        tokenizer=tf_tokenizer,
        **model.pipeline_kwargs,
    )
