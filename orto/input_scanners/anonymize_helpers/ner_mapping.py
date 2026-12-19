from typing import TypedDict

from orto.model import Model
from orto import model_ids


class NERConfig(TypedDict):
    PRESIDIO_SUPPORTED_ENTITIES: list[str]
    DEFAULT_MODEL: Model
    LABELS_TO_IGNORE: list[str]
    DEFAULT_EXPLANATION: str
    MODEL_TO_PRESIDIO_MAPPING: dict[str, str]
    CHUNK_OVERLAP_SIZE: int
    CHUNK_SIZE: int
    ID_ENTITY_NAME: str


_ORG_PERSON_LOCATION = ["LOCATION", "PERSON", "ORGANIZATION"]
_AI4PRIVACY_ENTITIES = [
    *_ORG_PERSON_LOCATION,
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "CRYPTO",
    "DATE_TIME",
    "IBAN_CODE",
    "IP_ADDRESS",
    "URL",
]
_ENGLISH_NER_LABELS = {"MISC": "O", "LOC": "LOCATION", "ORG": "ORGANIZATION", "PER": "PERSON"}
_AI4PRIVACY_LABELS = {
    "MISC": "O",
    "STREET": "LOCATION",
    "CITY": "LOCATION",
    "ZIPCODE": "LOCATION",
    "BUILDINGNUMBER": "LOCATION",
    "NEARBYGPSCOORDINATES": "LOCATION",
    "SECONDARYADDRESS": "LOCATION",
    "STATE": "LOCATION",
    "COUNTY": "LOCATION",
    "EMAIL": "EMAIL_ADDRESS",
    "COMPANYNAME": "ORGANIZATION",
    "PHONENUMBER": "PHONE_NUMBER",
    "FIRSTNAME": "PERSON",
    "LASTNAME": "PERSON",
    "MIDDLENAME": "PERSON",
    "CREDITCARDNUMBER": "CREDIT_CARD",
    "ETHEREUMADDRESS": "CRYPTO",
    "BITCOINADDRESS": "CRYPTO",
    "LITECOINADDRESS": "CRYPTO",
    "DATE": "DATE_TIME",
    "TIME": "DATE_TIME",
    "DOB": "DATE_OF_BIRTH",
    "IBAN": "IBAN_CODE",
    "IPV4": "IP_ADDRESS",
    "IPV6": "IP_ADDRESS",
    "IP": "IP_ADDRESS",
    "URL": "URL",
    "AGE": "AGE",
}


def _ner_conf(model: Model, entities: list[str], labels: dict[str, str]) -> NERConfig:
    """One NER config; the chunk sizes and the ID name are the same for every model."""
    return {
        "PRESIDIO_SUPPORTED_ENTITIES": list(entities),
        "DEFAULT_MODEL": model,
        "LABELS_TO_IGNORE": ["O", "CARDINAL"],
        "DEFAULT_EXPLANATION": f"Identified as {{}} by the {model.path} NER model",
        "MODEL_TO_PRESIDIO_MAPPING": dict(labels),
        "CHUNK_OVERLAP_SIZE": 40,
        "CHUNK_SIZE": 600,
        "ID_ENTITY_NAME": "ID",
    }


def _model(path, revision, onnx_path=None, onnx_revision=None, onnx_subfolder="onnx") -> Model:
    """A pinned model; onnx_path/onnx_revision default to the model's own (same repo)."""
    return Model(
        path=path,
        revision=revision,
        onnx_path=onnx_path or path,
        onnx_revision=onnx_revision or revision,
        onnx_subfolder=onnx_subfolder,
        pipeline_kwargs={"aggregation_strategy": "simple"},
        tokenizer_kwargs={"model_input_names": ["input_ids", "attention_mask"]},
    )


BERT_BASE_NER_CONF: NERConfig = _ner_conf(
    _model("dslim/bert-base-NER", "5271995b4b596a059d6efbce30031042aed67cb6"),
    _ORG_PERSON_LOCATION,
    _ENGLISH_NER_LABELS,
)

BERT_LARGE_NER_CONF: NERConfig = _ner_conf(
    _model("dslim/bert-large-NER", "13e784dccceca07aee7a7aab4ad487c605975423"),
    _ORG_PERSON_LOCATION,
    _ENGLISH_NER_LABELS,
)

BERT_ZH_NER_CONF: NERConfig = _ner_conf(
    _model(
        "gyr66/bert-base-chinese-finetuned-ner",
        "42abc0872240300638223d0e46b9aacdcbcd2906",
        onnx_path=model_ids.GYR66_BERT_BASE_CHINESE_FINETUNED_NER_ONNX,
        onnx_revision="8393f245f01cd153eb2a39fe06a3d4bb37da56fa",
        onnx_subfolder="",
    ),
    _ORG_PERSON_LOCATION,
    {"MISC": "O", "address": "LOCATION", "company": "ORGANIZATION", "name": "PERSON"},
)

DISTILBERT_AI4PRIVACY_v2_CONF: NERConfig = _ner_conf(
    _model(
        "Isotonic/distilbert_finetuned_ai4privacy_v2", "51d7b98bad735ff1af5bda6a6a9a7fbebd102ac9"
    ),
    _AI4PRIVACY_ENTITIES,
    _AI4PRIVACY_LABELS,
)

DEBERTA_AI4PRIVACY_v2_CONF: NERConfig = _ner_conf(
    _model(
        "Isotonic/deberta-v3-base_finetuned_ai4privacy_v2",
        "9ea992753ab2686be4a8f64605ccc7be197ad794",
    ),
    _AI4PRIVACY_ENTITIES,
    _AI4PRIVACY_LABELS,
)

_LAKSHYAKH93_LABELS = {
    "MISC": "O",
    "BUILDINGNUMBER": "LOCATION",
    "NEARBYGPSCOORDINATE": "LOCATION",
    "STREET": "LOCATION",
    "SECONDARYADDRESS": "LOCATION",
    "PHONE_NUMBER": "PHONE_NUMBER",
    "EMAIL": "EMAIL_ADDRESS",
    "COMPANY_NAME": "ORGANIZATION",
    "FIRSTNAME": "PERSON",
    "FULLNAME": "PERSON",
    "NAME": "PERSON",
    "LASTNAME": "PERSON",
    "MIDDLENAME": "PERSON",
    "DATE": "DATE_TIME",
    "TIME": "DATE_TIME",
    "BITCOINADDRESS": "CRYPTO",
    "URL": "URL",
    "ETHEREUMADDRESS": "CRYPTO",
    "IPV4": "IP_ADDRESS",
    "IPV6": "IP_ADDRESS",
    "CITY": "LOCATION",
    "ZIPCODE": "LOCATION",
    "STREETADDRESS": "LOCATION",
    "CREDITCARDNUMBER": "CREDIT_CARD",
    "STATE": "LOCATION",
    "COUNTY": "LOCATION",
    "SSN": "US_SSN",
    "LITECOINADDRESS": "CRYPTO",
    "IP": "IP_ADDRESS",
    "IBAN": "IBAN_CODE",
}


DEBERTA_LAKSHYAKH93_CONF: NERConfig = _ner_conf(
    _model(
        "lakshyakh93/deberta_finetuned_pii",
        "a038061af92047b0afbbd5ca07d7aa0521789379",
        onnx_path=model_ids.LAKSHYAKH93_DEBERTA_FINETUNED_PII_ONNX,
        onnx_revision="af5a07a0cb23bdf0164ef430cc0c965019c9ee24",
        onnx_subfolder="",
    ),
    _AI4PRIVACY_ENTITIES,
    _LAKSHYAKH93_LABELS,
)
