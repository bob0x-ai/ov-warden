"""Fixture lifecycle tests: deterministic setup and teardown of the test
account's synthetic content (AGENTS.md Testing section)."""

from __future__ import annotations

import pytest

from tests.support.fixtures import (
    CANARY_CONFIDENTIAL,
    CANARY_PEER_PRIVATE,
    _FILES,
    setup_fixtures,
    teardown_fixtures,
)
from tests.support.ov_rest import RestClient


def _client(test_ids, user):
    return RestClient(test_ids.server_url, test_ids.account, test_ids.identities[user])


def test_setup_creates_all_fixture_files(test_ids):
    created = setup_fixtures(test_ids)
    assert set(created) == {f.uri for f in _FILES}
    for f in _FILES:
        client = _client(test_ids, f.ov_user)
        assert client.exists(f.uri), f"fixture missing after setup: {f.uri}"


def test_setup_is_idempotent(test_ids):
    setup_fixtures(test_ids)
    again = setup_fixtures(test_ids)
    assert set(again) == {f.uri for f in _FILES}
    # No error, no duplicate side effects.
    for f in _FILES:
        assert _client(test_ids, f.ov_user).exists(f.uri)


def test_teardown_deletes_only_owned_fixtures(test_ids):
    # Establish a non-owned sentinel that teardown must NOT remove.
    rest = _client(test_ids, "growth")
    sentinel = "viking://user/growth/memories/events/teardown-sentinel.md"
    rest.write(sentinel, "not owned by the fixture manifest", mode="create", wait=True)
    try:
        created = setup_fixtures(test_ids)
        deleted = teardown_fixtures(test_ids)
        assert set(deleted) == set(created)
        for f in _FILES:
            assert not _client(test_ids, f.ov_user).exists(f.uri), f"fixture survived teardown: {f.uri}"
        assert rest.exists(sentinel), "teardown must not delete non-fixture data"
    finally:
        try:
            rest.delete(sentinel)
        except Exception:
            pass


def test_canary_content_present(test_ids):
    setup_fixtures(test_ids)
    growth = _client(test_ids, "growth")
    private = "viking://user/growth/peers/yan/memories/events/yan-private.md"
    confidential = "viking://user/growth/memories/confidential/partner-note.md"
    # Canary markers must be readable by the owning user key at L2.
    entries = growth.ls("viking://user/growth/peers/yan/memories/events")
    assert any(e["uri"] == private for e in entries)
    entries_conf = growth.ls("viking://user/growth/memories/confidential")
    assert any(e["uri"] == confidential for e in entries_conf)
