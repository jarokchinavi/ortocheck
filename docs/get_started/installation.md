# Installing Orto

## Prerequisites

Supported Python versions:

- 3.10
- 3.11
- 3.12

Running Orto for your business, from an empty server to the first decision? Follow the
[setup guide](setup_guide.md).

## Using `pip`

!!! note

    Consider installing the Orto python packages on a virtual environment like `venv` or `conda`.

```bash
pip install "orto @ git+https://github.com/jarokchinavi/ortocheck.git"
```

Orto is not on PyPI: a package there called "orto" is not ours.

This installs the Guard, the dashboard and the API. That is everything you need.

## Install from source

To install Orto from source, first clone the repo:

- Using HTTPS
```bash
git clone https://github.com/jarokchinavi/ortocheck.git
```
- Using SSH
```bash
git clone git@github.com:jarokchinavi/ortocheck.git
```

We recommend to use a virtual environment like `venv` or `conda` to install the package.

```bash
python -m venv venv
source venv/bin/activate
```

Then, install the package using `pip`:

```bash
python -m pip install ".[dev]"
```
