import copy
import json
from pathlib import Path

import pytest

from tidewall_collector import admission

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "contracts/codex_transcript_v2_vectors.json").read_text())
EXAMPLES = {entry["name"]: entry["observation"] for entry in VECTORS["observations"]}


@pytest.fixture
def contract():
    from tidewall_collector import transcript_contract

    return transcript_contract


def changed_observation(vector):
    observation = copy.deepcopy(EXAMPLES[vector["base"]])
    for field, value in vector["set"].items():
        target, _, nested = field.partition(".")
        if nested:
            observation[target][nested] = value
        else:
            observation[target] = value
    for key in vector["remove"]:
        observation.pop(key)
    return observation


@pytest.mark.parametrize(
    "vector", VECTORS["observations"], ids=lambda entry: entry["name"]
)
def test_qualified_vectors_match_exact_canonical_bytes_and_digest(contract, vector):
    observation = vector["observation"]
    assert contract.validate_observation(observation) is None
    assert admission.canonical(observation) == vector["canonical"].encode("ascii")
    assert admission.digest(vector["canonical"].encode("ascii")) == vector["sha256"]


@pytest.mark.parametrize(
    "vector", VECTORS["invalid_observations"], ids=lambda entry: entry["name"]
)
def test_disallowed_observation_shape_has_one_content_free_exception(contract, vector):
    with pytest.raises(admission.Invalid, match="^invalid_shape$"):
        contract.validate_observation(changed_observation(vector))


def receipt_args():
    receipt = copy.deepcopy(VECTORS["receipt"]["body"])
    expected = tuple((row["ordinal"], row["digest"]) for row in receipt["results"])
    return receipt, (receipt["enrollment_id"], receipt["batch_id"], expected)


def test_receipt_outcomes_bind_to_a_nonempty_original_prefix(contract):
    body, binding = receipt_args()
    assert (
        contract.receipt(admission.canonical(body), *binding)
        == VECTORS["receipt"]["outcomes"]
    )
    body["results"] = body["results"][:2]
    assert contract.receipt(admission.canonical(body), *binding) == [
        "accepted",
        "duplicate",
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"version": 1},
        {"version": True},
        {"version": 2.0},
        {"enrollment_id": "00000000-0000-4000-8000-000000000000"},
        {"batch_id": "00000000-0000-4000-8000-000000000000"},
        {"results": []},
        {"content": "private-canary"},
    ],
)
def test_invalid_receipt_envelopes_do_not_acknowledge_rows(contract, change):
    body, binding = receipt_args()
    with pytest.raises(admission.Invalid, match="^invalid_shape$"):
        contract.receipt(admission.canonical(body | change), *binding)


@pytest.mark.parametrize(
    "change",
    [
        {"ordinal": 41},
        {"digest": "0" * 64},
        {"outcome": "rejected"},
        {"event_id": "private-canary"},
        {"reason": "identity_conflict"},
    ],
)
def test_receipt_result_rejects_changes_to_order_digest_or_shape(contract, change):
    body, binding = receipt_args()
    body["results"][0].update(change)
    with pytest.raises(admission.Invalid, match="^invalid_shape$"):
        contract.receipt(admission.canonical(body), *binding)


def test_v2_observation_and_receipt_cannot_be_interpreted_as_v1(contract):
    with pytest.raises(admission.Invalid):
        admission.validate_observation(EXAMPLES["session_start"])
    body, binding = receipt_args()
    with pytest.raises(admission.Invalid):
        admission.receipt(admission.canonical(body), *binding)


def test_contract_hash_is_pinned_to_the_published_bytes(contract):
    assert contract.CONTRACT == admission.digest(
        (ROOT / "contracts/codex_transcript_v2.json").read_bytes()
    )
