"""Markers for the review-finding regression tests (see conftest.py for the index).

open_bug(...)   the finding is still open: strict xfail. While the bug is there the test "xfails" and CI
                stays green. When someone fixes it the test passes, strict xfail turns that into a
                failure, and the marker should then be deleted so the test guards the fix from now on.
stretch(...)    a "missed in the evaluation" item that was out of the required scope: non-strict xfail,
                so it never turns CI red either way.
"""

import pytest

PR_URL = "https://github.com/me9ded/AI-project/pull/{pr}"


def open_bug(pr: int, reviewer: str, item: str):
    return pytest.mark.xfail(strict=True, reason=f"open review finding: PR #{pr}, {reviewer} {item} "
                                                 f"({PR_URL.format(pr=pr)}). Delete this marker once fixed.")


def stretch(pr: int, reviewer: str, item: str):
    return pytest.mark.xfail(strict=False, reason=f"stretch item, not required scope: PR #{pr}, "
                                                  f"{reviewer} {item}")
