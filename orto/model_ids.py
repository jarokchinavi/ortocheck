"""Single place for Hugging Face model IDs (pre-converted ONNX / fine-tuned models).

These IDs reference third-party repositories on Hugging Face and must keep their
original names so downloads keep working.

NOT used by default (license unclear): CODEBERT_BASE_MALICIOUS_URLS_ONNX, DISTILROBERTA_BIAS_ONNX,
GUISHE_NUNER_V1_ORGS_ONNX. Scanners raise LicenseUnclearError unless you pass your own model.
"""

CODEBERT_BASE_MALICIOUS_URLS_ONNX = "ProtectAI/codebert-base-Malicious_URLs-onnx"
DEBERTA_V3_BASE_PROMPT_INJECTION = "ProtectAI/deberta-v3-base-prompt-injection"
DEBERTA_V3_BASE_PROMPT_INJECTION_V2 = "ProtectAI/deberta-v3-base-prompt-injection-v2"
DISTILROBERTA_BASE_REJECTION_V1 = "ProtectAI/distilroberta-base-rejection-v1"
DISTILROBERTA_BIAS_ONNX = "ProtectAI/distilroberta-bias-onnx"
GYR66_BERT_BASE_CHINESE_FINETUNED_NER_ONNX = "ProtectAI/gyr66-bert-base-chinese-finetuned-ner-onnx"
UNBIASED_TOXIC_ROBERTA_ONNX = "ProtectAI/unbiased-toxic-roberta-onnx"
XLM_ROBERTA_BASE_LANGUAGE_DETECTION_ONNX = "ProtectAI/xlm-roberta-base-language-detection-onnx"
MORITZLAURER_ROBERTA_BASE_ZEROSHOT_V2_0_C_ONNX = "protectai/MoritzLaurer-roberta-base-zeroshot-v2.0-c-onnx"
DEBERTA_V3_SMALL_PROMPT_INJECTION_V2 = "protectai/deberta-v3-small-prompt-injection-v2"
GUISHE_NUNER_V1_ORGS_ONNX = "protectai/guishe-nuner-v1_orgs-onnx"
LAKSHYAKH93_DEBERTA_FINETUNED_PII_ONNX = "protectai/lakshyakh93-deberta_finetuned_pii-onnx"
VISHNUN_CODENLBERT_SM_ONNX = "protectai/vishnun-codenlbert-sm-onnx"
VISHNUN_CODENLBERT_TINY_ONNX = "protectai/vishnun-codenlbert-tiny-onnx"
