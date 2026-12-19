# Orto - The Security Toolkit for LLM Interactions

Orto is a comprehensive tool designed to fortify the security of Large Language Models (LLMs).

[**Documentation**](https://jarokchinavi.github.io/ortocheck/) | [**Changelog**](https://jarokchinavi.github.io/ortocheck/changelog/)

[![GitHub
stars](https://img.shields.io/github/stars/jarokchinavi/ortocheck.svg?style=social&label=Star&maxAge=2592000)](https://GitHub.com/jarokchinavi/ortocheck/stargazers/)
[![MIT license](https://img.shields.io/badge/license-MIT-brightgreen.svg)](http://opensource.org/licenses/MIT)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

## What is Orto?

![Orto](https://github.com/jarokchinavi/ortocheck/blob/main/docs/assets/flow.png?raw=true)

Release 1 guards what your AI assistants do: allowed actions, money limits, links, secrets, and a wait for
your Yes when an action carries a card number, bank account number or ID number. Checks of the messages
themselves (harmful language, prompt injection) are coming soon.

## Installation

Install Orto straight from this repository (Orto is not on PyPI; a package there called "orto" is not ours):

```sh
pip install "orto @ git+https://github.com/jarokchinavi/ortocheck.git"            # Guard, dashboard and API
pip install "orto[checks] @ git+https://github.com/jarokchinavi/ortocheck.git"    # message checks are coming soon (this adds the software they will need)
```

## Getting Started

**Important Notes**:

- Orto is designed for easy integration and deployment in production environments. While it's ready to use
  out-of-the-box, please be informed that we're constantly improving and updating the repository.
- Base functionality requires a limited number of libraries. As you explore more advanced features, necessary libraries
  will be automatically installed.
- Ensure you're using Python version 3.9 or higher. Confirm with: `python --version`.
- Library installation issues? Consider upgrading pip: `python -m pip install --upgrade pip`.

**Examples**:

- Get started with [ChatGPT and Orto](./examples/openai_api.py).
- Deploy Orto as [API](https://jarokchinavi.github.io/ortocheck/api/overview/)

## Supported scanners

### Prompt scanners

- [Anonymize](https://jarokchinavi.github.io/ortocheck/input_scanners/anonymize/)
- [BanCode](./docs/input_scanners/ban_code.md)
- [BanCompetitors](https://jarokchinavi.github.io/ortocheck/input_scanners/ban_competitors/)
- [BanSubstrings](https://jarokchinavi.github.io/ortocheck/input_scanners/ban_substrings/)
- [BanTopics](https://jarokchinavi.github.io/ortocheck/input_scanners/ban_topics/)
- [Code](https://jarokchinavi.github.io/ortocheck/input_scanners/code/)
- [Gibberish](https://jarokchinavi.github.io/ortocheck/input_scanners/gibberish/)
- [InvisibleText](https://jarokchinavi.github.io/ortocheck/input_scanners/invisible_text/)
- [Language](https://jarokchinavi.github.io/ortocheck/input_scanners/language/)
- [PromptInjection](https://jarokchinavi.github.io/ortocheck/input_scanners/prompt_injection/)
- [Regex](https://jarokchinavi.github.io/ortocheck/input_scanners/regex/)
- [Secrets](https://jarokchinavi.github.io/ortocheck/input_scanners/secrets/)
- [Sentiment](https://jarokchinavi.github.io/ortocheck/input_scanners/sentiment/)
- [TokenLimit](https://jarokchinavi.github.io/ortocheck/input_scanners/token_limit/)
- [Toxicity](https://jarokchinavi.github.io/ortocheck/input_scanners/toxicity/)

### Output scanners

- [BanCode](./docs/output_scanners/ban_code.md)
- [BanCompetitors](https://jarokchinavi.github.io/ortocheck/output_scanners/ban_competitors/)
- [BanSubstrings](https://jarokchinavi.github.io/ortocheck/output_scanners/ban_substrings/)
- [BanTopics](https://jarokchinavi.github.io/ortocheck/output_scanners/ban_topics/)
- [Bias](https://jarokchinavi.github.io/ortocheck/output_scanners/bias/)
- [Code](https://jarokchinavi.github.io/ortocheck/output_scanners/code/)
- [Deanonymize](https://jarokchinavi.github.io/ortocheck/output_scanners/deanonymize/)
- [JSON](https://jarokchinavi.github.io/ortocheck/output_scanners/json/)
- [Language](https://jarokchinavi.github.io/ortocheck/output_scanners/language/)
- [LanguageSame](https://jarokchinavi.github.io/ortocheck/output_scanners/language_same/)
- [MaliciousURLs](https://jarokchinavi.github.io/ortocheck/output_scanners/malicious_urls/)
- [NoRefusal](https://jarokchinavi.github.io/ortocheck/output_scanners/no_refusal/)
- [PrivateData](https://jarokchinavi.github.io/ortocheck/get_started/customer_data/#replies-allowed-but-cleaned)
- [ReadingTime](https://jarokchinavi.github.io/ortocheck/output_scanners/reading_time/)
- [FactualConsistency](https://jarokchinavi.github.io/ortocheck/output_scanners/factual_consistency/)
- [Gibberish](https://jarokchinavi.github.io/ortocheck/output_scanners/gibberish/)
- [Regex](https://jarokchinavi.github.io/ortocheck/output_scanners/regex/)
- [Relevance](https://jarokchinavi.github.io/ortocheck/output_scanners/relevance/)
- [Sensitive](https://jarokchinavi.github.io/ortocheck/output_scanners/sensitive/)
- [Sentiment](https://jarokchinavi.github.io/ortocheck/output_scanners/sentiment/)
- [Toxicity](https://jarokchinavi.github.io/ortocheck/output_scanners/toxicity/)
- [URLReachability](https://jarokchinavi.github.io/ortocheck/output_scanners/url_reachability/)

## Community, Contributing, Docs & Support

Orto is an open source solution.
We are committed to a transparent development process and highly appreciate any contributions.
Whether you are helping us fix bugs, propose new features, improve our documentation or spread the word,
we would love to have you as part of our community.

- Give us a ⭐️ github star ⭐️ on the top of this page to support what we're doing,
  it means a lot for open source projects!
- Read our
  [docs](https://jarokchinavi.github.io/ortocheck/)
  for more info about how to use and customize Orto, and for step-by-step tutorials.
- Post a [Github
  Issue](https://github.com/jarokchinavi/ortocheck/issues) to submit a bug report, feature request, or suggest an improvement.
- To contribute to the package, check out our [contribution guidelines](CONTRIBUTING.md), and open a PR.

