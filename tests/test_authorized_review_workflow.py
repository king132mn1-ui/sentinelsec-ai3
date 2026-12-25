from pathlib import Path


WORKFLOW = Path(".github/workflows/authorized-review.yml")


def test_authorized_review_pins_and_verifies_exact_commit():
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "source_commit_sha:" in text
    assert 're.fullmatch(r"[0-9a-fA-F]{40}"' in text
    assert "SOURCE_COMMIT_SHA=\"$(printf '%s' \"$SOURCE_COMMIT_SHA\" | tr '[:upper:]' '[:lower:]')\"" in text
    assert 'git -C target-source fetch --depth 1 origin "$SOURCE_COMMIT_SHA"' in text
    assert 'git -C target-source checkout --detach FETCH_HEAD' in text
    assert 'test "$ACTUAL_SHA" = "$SOURCE_COMMIT_SHA"' in text
    assert "expected_commit=" in text
    assert "actual_commit=" in text


def test_authorized_review_does_not_clone_a_moving_default_branch():
    text = WORKFLOW.read_text(encoding="utf-8")

    assert 'git clone --depth 1 --no-tags "$REPO_URL" target-source' not in text
