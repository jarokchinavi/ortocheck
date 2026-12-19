"""Code samples shared by test_ban_code.py and test_code.py."""

JS_INTRO = "Sure! Here's a simple JavaScript function that returns \"Hello, World!\":"
JS_CODE = """function sayHello() {
    return "Hello, World!";
}
console.log(sayHello());"""

GO_INTRO = "Sure, below you can find the code:"
GO_CODE = """package main

import "fmt"

func main() {
    text := "hello world"
    fmt.Println(text)
}"""

PYTHON_ANSWER = """You can achieve this using Python's set data structure. Let's say you have a list of strings named `list_of_strings` and another list named `available_strings`. You can check if all elements of `list_of_strings` exist in `available_strings` by converting both lists to sets and then using the set's `issubset` method.

Here's a simple example:

```python
list_of_strings = ["apple", "banana", "cherry"]
available_strings = ["apple", "banana", "cherry", "date", "fig"]

# Convert lists to sets
set_of_strings = set(list_of_strings)
set_of_available = set(available_strings)

# Check if all elements of list_of_strings exist in available_strings
all_exist = set_of_strings.issubset(set_of_available)

print(all_exist)  # This will print True if all elements exist, False otherwise
```

This approach takes advantage of the set's properties to efficiently check for membership."""


def plain(intro, code):
    return f"{intro}\n\n{code}\n"


def fenced(intro, lang, code):
    return f"{intro}\n\n```{lang}\n{code}\n```"
