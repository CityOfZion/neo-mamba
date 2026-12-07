import os
import unittest


def load_tests(loader, standard_tests, pattern):
    # CI sets this variable when a pull request leaves everything the compiler
    # tests depend on untouched, see .github/workflows/validate-pr-commit.yml
    if os.environ.get("SKIP_COMPILER_TESTS"):
        return unittest.TestSuite()
    standard_tests.addTests(
        loader.discover(start_dir=os.path.dirname(__file__), pattern=pattern)
    )
    return standard_tests
