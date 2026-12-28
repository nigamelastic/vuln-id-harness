import pytest
from pydantic import ValidationError

from vidh.schemas import (
    CardOutcome,
    ChainRecord,
    FindingMeta,
    Intake,
    Plan,
    dump_yaml,
    load_yaml,
    validate_cvss_vector,
)


def valid_intake() -> dict:
    return {
        "schema_version": 1,
        "target": {
            "repo": "jupyterhub/jupyterhub",
            "url": "https://github.com/jupyterhub/jupyterhub",
            "package_ecosystem": "pypi",
            "default_branch": "main",
        },
        "scope": {
            "audit_commit": "c72fbfc",
            "latest_release_tag": "6.3.0",
            "latest_release_commit": "aff9cee",
        },
        "disclosure": {
            "channel": "github-pvr",
            "contact": "https://github.com/jupyterhub/jupyterhub/security/advisories/new",
            "policy_url": "https://github.com/jupyterhub/jupyterhub/security/policy",
            "cvss_version": "3.1",
            "ai_disclosure_required": True,
            "human_submits": True,
        },
        "constraints": {
            "local_labs_only": True,
            "no_public_poc": True,
            "impact_only": True,
            "one_root_cause_per_report": True,
        },
    }


def test_intake_valid():
    intake = Intake.model_validate(valid_intake())
    assert intake.target.repo == "jupyterhub/jupyterhub"
    assert intake.disclosure.channel == "github-pvr"
    assert intake.constraints.local_labs_only is True


@pytest.mark.parametrize(
    "constraint",
    ["local_labs_only", "no_public_poc", "impact_only", "one_root_cause_per_report"],
)
def test_intake_constraints_cannot_be_false(constraint):
    data = valid_intake()
    data["constraints"][constraint] = False
    with pytest.raises(ValidationError):
        Intake.model_validate(data)


def test_intake_human_submits_must_be_true():
    data = valid_intake()
    data["disclosure"]["human_submits"] = False
    with pytest.raises(ValidationError):
        Intake.model_validate(data)


@pytest.mark.parametrize("contact", ["", "   ", "<contact>", "TBD", "none"])
def test_intake_refuses_missing_disclosure_contact(contact):
    data = valid_intake()
    data["disclosure"]["contact"] = contact
    with pytest.raises(ValidationError):
        Intake.model_validate(data)


@pytest.mark.parametrize("field,bad", [("channel", "carrier-pigeon"), ("cvss_version", "9.9")])
def test_intake_rejects_invalid_disclosure_fields(field, bad):
    data = valid_intake()
    data["disclosure"][field] = bad
    with pytest.raises(ValidationError):
        Intake.model_validate(data)


def test_intake_rejects_bad_repo():
    data = valid_intake()
    data["target"]["repo"] = "not-a-repo"
    with pytest.raises(ValidationError):
        Intake.model_validate(data)


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    ],
)
def test_cvss_valid_vectors(vector):
    assert validate_cvss_vector(vector) == vector


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ],
)
def test_cvss_invalid_vectors(vector):
    with pytest.raises(ValueError):
        validate_cvss_vector(vector)


def test_finding_meta_class_alias_roundtrip():
    meta = FindingMeta.model_validate(
        {
            "id": "FIND-widget-001",
            "target": "acme/widget",
            "status": "LEAD",
            "class": "CWE-918 SSRF",
            "component": "src/fetch.py:42",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        }
    )
    assert meta.cls == "CWE-918 SSRF"
    dumped = meta.model_dump(by_alias=True, exclude_none=False)
    assert "class" in dumped and "cls" not in dumped
    parsed = load_yaml(dump_yaml(dumped))
    again = FindingMeta.model_validate(parsed)
    assert again == meta


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", "FIND-001"),
        ("id", "BAD-widget-001"),
        ("target", "no-slash"),
        ("cvss", "CVSS:3.1/AV:Z/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ],
)
def test_finding_meta_rejects_invalid(field, value):
    data = {
        "id": "FIND-widget-001",
        "target": "acme/widget",
        "class": "CWE-918 SSRF",
        "component": "src/fetch.py:42",
    }
    data[field] = value
    with pytest.raises(ValidationError):
        FindingMeta.model_validate(data)


def test_card_outcome_skip_requires_reason():
    with pytest.raises(ValidationError):
        CardOutcome(card="01-authn", result="SKIP", reason="")
    with pytest.raises(ValidationError):
        CardOutcome(card="01-authn", result="SKIP", reason="<reason>")
    ok = CardOutcome(card="01-authn", result="SKIP", reason="not applicable: no session surface")
    assert ok.reason.startswith("not applicable")


def test_plan_roundtrip_json():
    plan = Plan(
        target="acme/widget",
        audit_commit="abc",
        status="running",
        hypotheses=[],
        applicable_cards=["13-recent-fix-bypass-mining"],
        card_outcomes=[CardOutcome(card="13-recent-fix-bypass-mining", result=None)],
    )
    again = Plan.model_validate_json(plan.model_dump_json())
    assert again == plan


def test_chain_record_requires_verified_links_in_order():
    base = dict(
        target="acme/widget",
        finding_ids=["FIND-widget-001", "FIND-widget-002"],
        end_state_impact="SSRF -> metadata credential read",
    )
    good = ChainRecord.model_validate(
        {
            **base,
            "links": [{"src": "FIND-widget-001", "dst": "FIND-widget-002", "evidence": "output token used in link 2"}],
        }
    )
    assert good.verified
    with pytest.raises(ValidationError):
        ChainRecord.model_validate(
            {**base, "links": [{"src": "FIND-widget-001", "dst": "FIND-widget-002", "evidence": "N/A"}]}
        )
    with pytest.raises(ValidationError):
        ChainRecord.model_validate({**base, "links": []})
    with pytest.raises(ValidationError):
        ChainRecord.model_validate(
            {
                **base,
                "links": [{"src": "FIND-widget-002", "dst": "FIND-widget-001", "evidence": "reversed"}],
            }
        )
