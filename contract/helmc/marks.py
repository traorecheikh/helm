"""Markers shared by the tests."""
import pytest


def python_bug(reason):
    """Documents a bug the old Python agent had; the test pins the fixed behaviour and runs normally."""
    return pytest.mark.python_bug_fixed(reason)
