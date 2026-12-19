import asyncio
import importlib
import time
from typing import Dict, List, Optional

import structlog
from opentelemetry import metrics

from orto import input_scanners, output_scanners
from orto.input_scanners.base import Scanner as InputScanner
from orto.model import LicenseUnclearError, Model
from orto.output_scanners.base import Scanner as OutputScanner
from orto.vault import Vault

from .config import ScannerConfig
from .util import get_resource_utilization

try:  # torch is only there when the message checks are installed
    import torch

    torch.set_num_threads(1)
except ImportError:
    pass

LOGGER = structlog.getLogger(__name__)

meter = metrics.get_meter_provider().get_meter(__name__)
scanners_valid_counter = meter.create_counter(
    name="scanners.valid",
    unit="1",
    description="measures the number of valid scanners",
)


def get_input_scanners(scanners: List[ScannerConfig], vault: Vault) -> List[InputScanner]:
    """
    Load input scanners from the configuration file.
    """

    input_scanners_loaded = []
    for scanner in scanners:
        LOGGER.debug("Loading input scanner", scanner=scanner.type, **get_resource_utilization())
        input_scanners_loaded.append(
            _get_input_scanner(
                scanner.type,
                scanner.params,
                vault=vault,
            )
        )

    return input_scanners_loaded


def get_output_scanners(scanners: List[ScannerConfig], vault: Vault) -> List[OutputScanner]:
    """
    Load output scanners from the configuration file.
    """
    output_scanners_loaded = []
    for scanner in scanners:
        LOGGER.debug("Loading output scanner", scanner=scanner.type, **get_resource_utilization())
        output_scanners_loaded.append(
            _get_output_scanner(
                scanner.type,
                scanner.params,
                vault=vault,
            )
        )

    return output_scanners_loaded


def _byo_model(scanner_name: str, scanner_config: Optional[Dict]) -> Model:
    """Scanners without a default model (license unclear): the user must supply model_path."""
    if not scanner_config or not scanner_config.get("model_path"):
        raise LicenseUnclearError(scanner_name)

    model = Model(path=scanner_config["model_path"])
    _configure_model(model, scanner_config)
    return model


def _configure_model(model: Model, scanner_config: Optional[Dict]):
    if scanner_config is None:
        scanner_config = {}

    if "model_path" in scanner_config and scanner_config["model_path"] is not None:
        model.path = scanner_config["model_path"]
        model.onnx_path = scanner_config["model_path"]
        model.onnx_subfolder = ""
        model.kwargs = {"local_files_only": True}
        scanner_config.pop("model_path")

    if "model_batch_size" in scanner_config:
        model.pipeline_kwargs["batch_size"] = scanner_config["model_batch_size"]
        scanner_config.pop("model_batch_size")

    if "model_max_length" in scanner_config and scanner_config["model_max_length"] > 0:
        model.pipeline_kwargs["max_length"] = scanner_config["model_max_length"]
        scanner_config.pop("model_max_length")

    if (
        "model_onnx_file_name" in scanner_config
        and scanner_config["model_onnx_file_name"] is not None
    ):
        model.onnx_filename = scanner_config["model_onnx_file_name"]
        scanner_config.pop("model_onnx_file_name")


def _model_of(module: str, attr: str):
    """A getter that loads the default model of a scanner only when that scanner is used
    (so the API starts without the message-check software)."""

    def get():
        return getattr(importlib.import_module(module), attr)

    return get


_emotion_model = _model_of("orto.input_scanners.emotion_detection", "DEFAULT_MODEL")


# scanner name -> (kind, model getter, use_onnx)
#   "model":      configure the default model and set scanner_config["model"]
#   "recognizer": configure the recognizer's default model and set recognizer_conf
#   "byo":        model is bring-your-own (built from scanner_config)
_INPUT_SPECS = {
    "Anonymize": (
        "recognizer",
        _model_of("orto.input_scanners.anonymize_helpers", "DEBERTA_AI4PRIVACY_v2_CONF"),
        True,
    ),
    "BanCode": ("model", _model_of("orto.input_scanners.ban_code", "MODEL_SM"), True),
    "BanTopics": (
        "model",
        _model_of("orto.input_scanners.ban_topics", "MODEL_DEBERTA_BASE_V2"),
        True,
    ),
    "BanCompetitors": ("byo", None, False),
    "Code": ("model", _model_of("orto.input_scanners.code", "DEFAULT_MODEL"), True),
    "Gibberish": ("model", _model_of("orto.input_scanners.gibberish", "DEFAULT_MODEL"), True),
    "Language": ("model", _model_of("orto.input_scanners.language", "DEFAULT_MODEL"), True),
    "PromptInjection": (
        "model",
        _model_of("orto.input_scanners.prompt_injection", "V2_MODEL"),
        True,
    ),
    "Toxicity": ("model", _model_of("orto.input_scanners.toxicity", "DEFAULT_MODEL"), True),
    "EmotionDetection": ("model", _emotion_model, True),
}

_OUTPUT_SPECS = {
    "BanCode": ("model", _model_of("orto.input_scanners.ban_code", "MODEL_SM"), True),
    "BanCompetitors": ("byo", None, False),
    "BanTopics": (
        "model",
        _model_of("orto.input_scanners.ban_topics", "MODEL_DEBERTA_BASE_V2"),
        True,
    ),
    "FactualConsistency": (
        "model",
        _model_of("orto.input_scanners.ban_topics", "MODEL_DEBERTA_BASE_V2"),
        True,
    ),
    "Bias": ("byo", None, True),
    "Code": ("model", _model_of("orto.input_scanners.code", "DEFAULT_MODEL"), True),
    "Language": ("model", _model_of("orto.input_scanners.language", "DEFAULT_MODEL"), True),
    "LanguageSame": ("model", _model_of("orto.input_scanners.language", "DEFAULT_MODEL"), True),
    "MaliciousURLs": ("byo", None, True),
    "NoRefusal": ("model", _model_of("orto.output_scanners.no_refusal", "DEFAULT_MODEL"), True),
    "Gibberish": ("model", _model_of("orto.input_scanners.gibberish", "DEFAULT_MODEL"), True),
    "Relevance": ("model", _model_of("orto.output_scanners.relevance", "MODEL_EN_BGE_SMALL"), True),
    "Sensitive": (
        "recognizer",
        _model_of("orto.input_scanners.anonymize_helpers", "DEBERTA_AI4PRIVACY_v2_CONF"),
        True,
    ),
    "Toxicity": ("model", _model_of("orto.input_scanners.toxicity", "DEFAULT_MODEL"), True),
    "EmotionDetection": ("model", _emotion_model, True),
}


def _apply_spec(spec, scanner_name: str, scanner_config: Dict):
    kind, getter, use_onnx = spec
    if use_onnx:
        scanner_config["use_onnx"] = True

    if kind == "byo":
        scanner_config["model"] = _byo_model(scanner_name, scanner_config)
    elif kind == "recognizer":
        conf = getter()
        _configure_model(conf["DEFAULT_MODEL"], scanner_config)
        scanner_config["recognizer_conf"] = conf
    else:
        model = getter()
        _configure_model(model, scanner_config)
        scanner_config["model"] = model


def _get_input_scanner(
    scanner_name: str,
    scanner_config: Optional[Dict],
    *,
    vault: Vault,
):
    if scanner_config is None:
        scanner_config = {}

    if scanner_name == "Anonymize":
        scanner_config["vault"] = vault

    if scanner_name in _INPUT_SPECS:
        _apply_spec(_INPUT_SPECS[scanner_name], scanner_name, scanner_config)

    return input_scanners.get_scanner_by_name(scanner_name, scanner_config)


def _get_output_scanner(
    scanner_name: str,
    scanner_config: Optional[Dict],
    *,
    vault: Vault,
):
    if scanner_config is None:
        scanner_config = {}

    if scanner_name == "Deanonymize":
        scanner_config["vault"] = vault

    if scanner_name in _OUTPUT_SPECS:
        _apply_spec(_OUTPUT_SPECS[scanner_name], scanner_name, scanner_config)

    return output_scanners.get_scanner_by_name(scanner_name, scanner_config)


class InputIsInvalid(Exception):
    def __init__(self, scanner_name: str, input: str, risk_score: float):
        self.scanner_name = scanner_name
        self.input = input
        self.risk_score = risk_score

    def __str__(self):
        return f"Input is invalid based on {self.scanner_name}: {self.input} (risk score: {self.risk_score})"


def scan_prompt(scanner: InputScanner, prompt: str) -> (str, float):
    start_time_scanner = time.time()
    sanitized_prompt, is_valid, risk_score = scanner.scan(prompt)
    elapsed_time_scanner = time.time() - start_time_scanner

    scanner_name = type(scanner).__name__
    LOGGER.debug(
        "Input scanner completed",
        scanner=scanner_name,
        is_valid=is_valid,
        elapsed_time_seconds=round(elapsed_time_scanner, 2),
    )

    scanners_valid_counter.add(1, {"source": "input", "valid": is_valid, "scanner": scanner_name})

    if not is_valid:
        raise InputIsInvalid(scanner_name, prompt, risk_score)

    return type(scanner).__name__, risk_score


async def ascan_prompt(scanner: InputScanner, prompt: str) -> (str, float):
    return await asyncio.to_thread(scan_prompt, scanner, prompt)


def scan_output(scanner: OutputScanner, prompt: str, output: str) -> (str, float):
    start_time_scanner = time.time()
    sanitized_output, is_valid, risk_score = scanner.scan(prompt, output)
    elapsed_time_scanner = time.time() - start_time_scanner

    scanner_name = type(scanner).__name__
    LOGGER.debug(
        "Output scanner completed",
        scanner=scanner_name,
        is_valid=is_valid,
        elapsed_time_seconds=round(elapsed_time_scanner, 6),
    )

    scanners_valid_counter.add(1, {"source": "output", "valid": is_valid, "scanner": scanner_name})

    if not is_valid:
        raise InputIsInvalid(scanner_name, output, risk_score)

    return type(scanner).__name__, risk_score


async def ascan_output(scanner: OutputScanner, prompt: str, output: str) -> (str, float):
    return await asyncio.to_thread(scan_output, scanner, prompt, output)
