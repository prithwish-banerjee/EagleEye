from modules.risk_engine import risk_class


def test_risk_classifications():
    assert risk_class(10) == "Low Risk"
    assert risk_class(35) == "Medium Risk"
    assert risk_class(70) == "High Risk"
