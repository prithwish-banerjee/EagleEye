def risk_class(score):
    if score >= 70:
        return "High Risk"
    if score >= 35:
        return "Medium Risk"
    return "Low Risk"
