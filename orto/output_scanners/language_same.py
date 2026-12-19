from __future__ import annotations

from orto.input_scanners.language import DEFAULT_MODEL
from orto.model import Model
from orto.transformers_helpers import build_text_classifier
from orto.util import get_logger

from .base import Scanner

LOGGER = get_logger()


class LanguageSame(Scanner):
    """
    LanguageSame class is responsible for detecting and comparing the language of given prompt and model output to ensure they are the same.
    """

    def __init__(
        self,
        *,
        model: Model | None = None,
        threshold: float = 0.1,
        use_onnx: bool = False,
    ) -> None:
        """
        Initializes the LanguageSame scanner.

        Parameters:
            model (Model, optional): Model to be used for scanning. Default is None.
            threshold (float): Minimum confidence score
            use_onnx (bool): Whether to use ONNX for inference. Default is False.
        """

        self._threshold = threshold

        if model is None:
            model = DEFAULT_MODEL

        self._pipeline = build_text_classifier(model, use_onnx)

    def scan(self, prompt: str, output: str) -> tuple[str, bool, float]:
        if prompt.strip() == "" or output.strip() == "":
            return prompt, True, -1.0

        detected_languages = self._pipeline([prompt, output])
        prompt_languages = [
            detected_language["label"]
            for detected_language in detected_languages[0]
            if detected_language["score"] > self._threshold
        ]
        output_languages = [
            detected_language["label"]
            for detected_language in detected_languages[1]
            if detected_language["score"] > self._threshold
        ]

        if len(prompt_languages) == 0:
            LOGGER.warning("None of languages are above found in the prompt")
            return output, False, 1.0

        if len(output_languages) == 0:
            LOGGER.warning("None of languages are above threshold found in the output")
            return output, False, 1.0

        common_languages = list(set(prompt_languages).intersection(output_languages))
        if len(common_languages) == 0:
            LOGGER.warning(
                "No common languages in the output and prompt",
                common_languages=common_languages,
            )
            return output, False, 1.0

        LOGGER.debug(
            "Languages are found in the prompt and output",
            common_languages=common_languages,
        )
        return output, True, -1.0
