"""Write path, recall, restore, explain, correct, purge and the key checks."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tabula.errors import DisabledError, InvalidInputError, KeyMaterialError, NotFoundError
from tabula.gate import TOKEN_RE, tokens_in
from tabula.memory import Tabula

AADHAAR = "2341 2341 2346"  # published synthetic test value (valid Verhoeff)


def test_remember_returns_types_and_counts_never_values(tab: Tabula) -> None:
    out = tab.remember(f"Mail asha.rao@example.in, Aadhaar {AADHAAR}.", user_id="asha")
    assert out["status"] == "stored"
    assert out["entities"] == {"EMAIL_ADDRESS": 1, "IN_AADHAAR": 1}
    assert "asha.rao" not in repr(out) and "2341" not in repr(out)


def test_same_value_same_token_whatever_the_formatting(tab: Tabula) -> None:
    a = tab.remember(f"Aadhaar {AADHAAR}", user_id="u1")
    b = tab.remember(f"aadhaar no {AADHAAR.replace(' ', '')}", user_id="u2")
    ta = tokens_in(tab._read(a["memory_id"]))
    tb = tokens_in(tab._read(b["memory_id"]))
    assert ta and ta == tb


def test_recall_returns_tokens_and_provenance(tab: Tabula) -> None:
    tab.remember("Reach me at meera@example.com, I like masala chai.", user_id="meera")
    res = tab.recall("meera@example.com")
    assert res["count"] >= 1
    hit = res["results"][0]
    assert "meera@example.com" not in hit["content"] and TOKEN_RE.search(hit["content"])
    assert hit["provenance"]["trust"] == "user"
    # a token from one result can be fed back into recall
    assert tab.recall(tokens_in(hit["content"])[0])["count"] >= 1


def test_restore_round_trip_and_off_by_default(tab: Tabula, locked: Tabula) -> None:
    text = f"Aadhaar {AADHAAR}, mail asha.rao@example.in"
    tab.remember(text, user_id="asha")
    content = tab.recall("asha.rao@example.in")["results"][0]["content"]
    assert tab.restore(content)["text"] == text
    with pytest.raises(DisabledError):
        locked.restore(content)


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(local=st.from_regex(r"[a-z]{3,10}", fullmatch=True), domain=st.from_regex(r"[a-z]{3,10}", fullmatch=True),
       note=st.sampled_from(["prefers tea", "works nights", "likes cricket"]))
def test_round_trip_property(tab: Tabula, local: str, domain: str, note: str) -> None:
    email = f"{local}.x@{domain}.com"
    text = f"My email is {email} and I {note}."
    out = tab.remember(text, user_id=f"user-{local}")
    stored = tab._read(out["memory_id"])
    assert email not in stored
    assert tab.restore(stored)["text"] == text


def test_planted_token_is_defanged(tab: Tabula) -> None:
    fake = "<<EMAIL_ADDRESS#0123456789abcdef>>"
    out = tab.remember(f"Note about {fake} please", user_id="mallory")
    stored = tab._read(out["memory_id"])
    assert fake not in stored
    assert tab.explain(out["memory_id"])["subjects"] == 1  # only the author


def test_secret_is_tokenized(tab: Tabula) -> None:
    secret = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    out = tab.remember(f"The billing key is {secret}", user_id="ops")
    assert secret not in tab._read(out["memory_id"])
    assert out["entity_count"] == 1


def test_window_summary_has_every_turn_as_parent(tab: Tabula) -> None:
    ids = [tab.remember(t, user_id="dev", session_id="s")["memory_id"] for t in (
        "I like trekking.", "My favourite food is misal pav.", "I work as a teacher.", "Remind me to book tickets.")]
    summary = tab.status()["memories"]["summary"]
    assert summary == 1
    sid = tab.recall("trekking", kinds=("summary",))["results"][0]["memory_id"]
    assert sorted(tab.explain(sid)["parents"]) == sorted(ids)


def test_explain_has_no_content(tab: Tabula) -> None:
    out = tab.remember("My email is z@example.com and I like tea.", user_id="z")
    info = tab.explain(out["memory_id"])
    assert "z@example.com" not in repr(info)
    assert info["children"] == out["facts"]
    with pytest.raises(NotFoundError):
        tab.explain("m_missing")


def test_correct_supersedes_and_rederives(tab: Tabula) -> None:
    first = tab.remember("I work at a bakery in Kochi.", user_id="ravi")
    out = tab.correct(first["memory_id"], "I work at a library in Kochi.")
    assert out["erased"]["messages"] == 1 and out["erased"]["facts"] == 1
    assert tab.recall("bakery")["count"] == 0
    assert tab.recall("library")["count"] >= 1
    with pytest.raises(NotFoundError):
        tab.explain(first["memory_id"])


def test_only_messages_can_be_corrected(tab: Tabula) -> None:
    out = tab.remember("I work at a bakery in Kochi.", user_id="ravi")
    with pytest.raises(InvalidInputError):
        tab.correct(out["facts"][0], "x y z")


def test_purge_expired(tab: Tabula) -> None:
    out = tab.remember("Meeting with the auditor next week.", user_id="ops", retention_days=1)
    assert out["expires_at"] is not None
    tab.remember("I like long walks in the evening.", user_id="ops")
    tab.store.db.execute("UPDATE memories SET expires_at = ? WHERE expires_at IS NOT NULL", (time.time() - 1,))
    assert tab.recall("auditor")["count"] == 0  # expired memories are skipped at read time
    res = tab.purge_expired()
    assert res["erased"]["messages"] == 1
    assert tab.recall("walks")["count"] >= 1


def test_purpose_allow_list(make: Callable[..., Tabula]) -> None:
    t = make(purposes=("support",))
    assert t.remember("I like tea.", user_id="a", purpose="support")["purpose"] == "support"
    with pytest.raises(InvalidInputError):
        t.remember("I like tea.", user_id="a", purpose="marketing")


def test_wrong_root_key_is_refused(tab: Tabula, make: Callable[..., Tabula]) -> None:
    tab.remember("I like tea.", user_id="a")
    tab.close()
    with pytest.raises(KeyMaterialError):
        make(root_key="A" * 43 + "=")


def test_invalid_inputs(tab: Tabula) -> None:
    with pytest.raises(InvalidInputError):
        tab.remember("   ", user_id="a")
    with pytest.raises(InvalidInputError):
        tab.remember("hello there friend", user_id="")
    with pytest.raises(InvalidInputError):
        tab.remember("hello there friend", user_id="a", source="martian")
