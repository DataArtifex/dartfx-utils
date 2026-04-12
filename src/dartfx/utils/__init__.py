
from .spss import SPSSFile, SPSSHeader

__all__ = ["SPSSFile", "SPSSHeader", "hello"]


def hello(name: str = "World") -> str:

    """Return a greeting."""
    return f"Hello, {name}!"
