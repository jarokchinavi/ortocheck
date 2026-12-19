from __future__ import annotations

import re

from orto.model import Model
from orto.transformers_helpers import build_text_classifier
from orto.util import calculate_risk_score, get_logger, remove_markdown

from .base import Scanner
from orto import model_ids

LOGGER = get_logger()

MODEL_SM = Model(
    path="vishnun/codenlbert-sm",
    revision="caa3d167fd262c76c7da23cd72c1d24cfdcafd0f",
    onnx_path=model_ids.VISHNUN_CODENLBERT_SM_ONNX,
    onnx_revision="2b1d298410bd98832e41e3da82e20f6d8dff1bc7",
    pipeline_kwargs={
        "max_length": 128,
        "truncation": True,
        "return_token_type_ids": True,
    },
)

MODEL_TINY = Model(
    path="vishnun/codenlbert-tiny",
    revision="2caf5a621b29c50038ee081479a82f192e9a5e69",
    onnx_path=model_ids.VISHNUN_CODENLBERT_TINY_ONNX,
    onnx_revision="84148cb4b3f08fe44705e2d8ed81505450ae8abd",
    pipeline_kwargs={
        "max_length": 128,
        "truncation": True,
        "return_token_type_ids": True,
    },
)


class BanCode(Scanner):
    """
    A scanner that detects if input is code and blocks it.
    """

    def __init__(
        self,
        *,
        model: Model | None = None,
        threshold: float = 0.97,
        use_onnx: bool = False,
    ) -> None:
        """
        Initializes the BanCode scanner.

        Parameters:
           model (Model, optional): The model object.
           threshold (float): The probability threshold. Default is 0.97.
           use_onnx (bool): Whether to use ONNX instead of PyTorch for inference.
        """

        self._threshold = threshold
        if model is None:
            model = MODEL_SM

        self._classifier = build_text_classifier(model, use_onnx)

    def scan(self, prompt: str) -> tuple[str, bool, float]:
        if prompt.strip() == "":
            return prompt, True, -1.0

        # Hack: Improve accuracy
        new_prompt = remove_markdown(prompt)  # Remove markdown
        new_prompt = re.sub(r"\d+\.\s+|[-*•]\s+", "", new_prompt)  # Remove list markers
        new_prompt = re.sub(r"\d+", "", new_prompt)  # Remove numbers
        new_prompt = re.sub(r'\.(?!\d)(?=[\s\'"“”‘’)\]}]|$)', "", new_prompt)  # Remove periods

        result = self._classifier(new_prompt)[0]
        score = round(
            result["score"] if result["label"] in "CODE" else 1 - result["score"],
            2,
        )

        if score > self._threshold:
            LOGGER.warning(
                "Detected code in the text",
                score=score,
                threshold=self._threshold,
                text=new_prompt,
            )

            return prompt, False, calculate_risk_score(score, self._threshold)

        LOGGER.debug(
            "No code detected in the text",
            score=score,
            threshold=self._threshold,
            text=new_prompt,
        )

        return prompt, True, calculate_risk_score(score, self._threshold)
