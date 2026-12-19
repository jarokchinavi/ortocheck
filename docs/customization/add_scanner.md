# Adding a new scanner

Orto can be extended to support new scanners, and to support additional models for the existing. These scanners could be added **via code** or **ad-hoc as part of the request**.

!!! note

    Before writing code, please read the [contributing guide](https://github.com/jarokchinavi/ortocheck/blob/main/CONTRIBUTING.md).

## Steps

The same steps apply to input (prompt) and output scanners; replace `<kind>` with `input_scanners` or `output_scanners`.

1. Create a new class in `orto/<kind>` that inherits from `base.Scanner` and implements the `scan` method. The `scan` method should return a tuple `str, bool, float`.
2. Add test cases for the new scanner in `tests/<kind>`.
3. Add the new scanner to the `orto/<kind>/__init__.py` `__all__` enum.
4. Write documentation in the `docs/<kind>` folder and add a link to the `mkdocs.yml` file.
5. Also, add a link to the documentation in `README.md`, and update the `docs/changelog.md` file.
