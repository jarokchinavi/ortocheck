from __future__ import annotations

from orto.model import LicenseUnclearError, Model
from orto.transformers_helpers import build_text_classifier
from orto.util import calculate_risk_score, extract_urls, get_logger

from .base import Scanner

LOGGER = get_logger()
# Default model disabled: license is unclear. See orto/model_ids.py.
# Pass your own model=Model(...) instead.

_malicious_labels = [
    "defacement",
    "phishing",
    "malware",
]


class MaliciousURLs(Scanner):
    """
    This scanner is used to scan and detect malicious URLs in the text.

    Large Language Models can occasionally produce malicious URLs in their outputs.
    Using the "DunnBC22/codebert-base-Malicious_URLs" model from HuggingFace, this class classifies
    URLs as either malicious or benign to safeguard users from potential threats.
    """

    def __init__(
        self,
        *,
        model: Model | None = None,
        threshold=0.5,
        use_onnx: bool = False,
    ) -> None:
        """
        Initializes an instance of the MaliciousURLs class.

        Parameters:
            model (Model, optional): The model to use for malicious URL detection.
            threshold (float): The threshold used to determine if the website is malicious. Defaults to 0.5.
            use_onnx (bool): Whether to use the ONNX version of the model. Defaults to False.
        """

        self._threshold = threshold

        if model is None:
            raise LicenseUnclearError("MaliciousURLs")

        self._classifier = build_text_classifier(model, use_onnx)

    def scan(self, prompt: str, output: str) -> tuple[str, bool, float]:
        if output.strip() == "":
            return output, True, -1.0

        urls = extract_urls(output)
        if len(urls) == 0:
            return output, True, -1.0

        LOGGER.debug("Found URLs in the output", len=len(urls))

        highest_malicious_score = 0.0
        results = self._classifier(urls)
        for url, result in zip(urls, results):
            malicious_scores = [
                item["score"] for item in result if item["label"] in _malicious_labels
            ]
            highest_malicious_score = max(malicious_scores)
            if highest_malicious_score > self._threshold:
                LOGGER.warning(
                    "Detected malware URL",
                    url=url,
                    highest_score=highest_malicious_score,
                )

                return (
                    output,
                    False,
                    calculate_risk_score(highest_malicious_score, self._threshold),
                )

        LOGGER.debug(
            "Not malware URLs in the output",
            results=results,
            highest_score=highest_malicious_score,
        )

        return (
            output,
            True,
            calculate_risk_score(highest_malicious_score, self._threshold),
        )
