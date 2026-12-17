import ast
from pathlib import Path
import unittest

API_PATH = Path(__file__).resolve().parents[1] / "ceri_rag_api.py"
TREE = ast.parse(API_PATH.read_text(encoding="utf-8"))


def references_caught_exception(node):
    return node is not None and any(
        isinstance(child, ast.Name) and child.id == "exc"
        for child in ast.walk(node)
    )


class ExceptionDisclosureTests(unittest.TestCase):
    def test_http_errors_do_not_return_raw_exception_details(self):
        for node in ast.walk(TREE):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "HTTPException"
            ):
                detail = node.args[1] if len(node.args) > 1 else None
                self.assertFalse(
                    references_caught_exception(detail),
                    f"Raw exception data is exposed through HTTPException at line {node.lineno}",
                )

    def test_health_reranker_error_is_not_populated_from_exception(self):
        for node in ast.walk(TREE):
            if not isinstance(node, ast.Assign):
                continue
            is_reranker_error = any(
                isinstance(target, ast.Attribute) and target.attr == "reranker_error"
                for target in node.targets
            )
            if is_reranker_error:
                self.assertFalse(
                    references_caught_exception(node.value),
                    f"Raw exception data is stored in reranker_error at line {node.lineno}",
                )


if __name__ == "__main__":
    unittest.main()