from app.services.attack.coverage import (
    compute_coverage,
    current_technique_id,
    load_catalog,
    navigator_layer,
)


def test_catalog_shape():
    cat = load_catalog()
    assert len(cat["tactics"]) >= 14
    assert len(cat["techniques"]) > 500
    assert "MITRE" in cat["attribution"]


def test_revoked_ids_follow_replacement():
    assert current_technique_id("T1562.008") == "T1685.002"
    assert current_technique_id("t1110") == "T1110"


def test_coverage_statuses():
    rules = [
        {"id": "1", "name": "brute", "enabled": True, "mitre_techniques": ["T1110.001"]},
        {"id": "2", "name": "scan", "enabled": False, "mitre_technique": "T1046"},
        {"id": "3", "name": "c2", "enabled": True, "mitre_technique": "T1071"},
        {"id": "4", "name": "bogus", "enabled": True, "mitre_technique": "T9999"},
    ]
    cov = compute_coverage(rules, alert_counts={"T1110.001": 3})
    techs = {t["id"]: t for tac in cov["tactics"] for t in tac["techniques"]}
    assert techs["T1110"]["status"] == "partial"
    assert techs["T1110"]["alerts"] == 3
    assert techs["T1046"]["status"] == "disabled"
    assert techs["T1071"]["status"] == "covered"
    assert techs["T1003"]["status"] == "gap"
    assert cov["unknown_techniques"] == {"T9999": ["bogus"]}
    assert cov["summary"]["covered_techniques"] == 2


def test_platform_filter_shrinks_matrix():
    full = compute_coverage([])["summary"]["total_techniques"]
    cloud = compute_coverage([], platforms={"IaaS", "Identity Provider"})["summary"]["total_techniques"]
    assert 0 < cloud < full


def test_navigator_layer():
    layer = navigator_layer([{"name": "a", "enabled": True, "mitre_technique": "T1110.001"},
                             {"name": "b", "enabled": False, "mitre_technique": "T1046"}])
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1110.001"]["score"] == 1 and by_id["T1046"]["score"] == 0
