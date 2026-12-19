# Orto - The Security Toolkit for LLM Interactions

Orto is a comprehensive tool designed to fortify the security of Large Language Models (LLMs).

[**Changelog**](./changelog.md)

## What is Orto?

![Orto](./assets/flow.png)

By offering sanitization, detection of harmful language, prevention of data leakage, and resistance against prompt
injection attacks, Orto ensures that your interactions with LLMs remain safe and secure.

## Installation

Install Orto straight from its GitHub repository (Orto is not on PyPI; a package there called "orto" is not ours):

```sh
pip install "orto @ git+https://github.com/jarokchinavi/ortocheck.git"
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

- Get started with [ChatGPT and Orto](https://github.com/jarokchinavi/ortocheck/blob/main/examples/openai_api.py).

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
- To contribute to the package, check out our [contribution guidelines](https://github.com/jarokchinavi/ortocheck/blob/main/CONTRIBUTING.md), and open a PR.

