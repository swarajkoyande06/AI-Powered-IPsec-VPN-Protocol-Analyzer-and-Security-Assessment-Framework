from app.security.scorer import SEVERITY_ORDER


def generate_findings(security_assessment):
    """
    Return the assessment's findings, de-duplicated and sorted by severity.

    The scorer is the single source of truth for findings (it knows about
    AEAD ciphers, replay evidence, IKEv1 and confidence values), so this
    function no longer re-derives them from keys the scorer never emits.
    """

    findings = security_assessment.get("findings") or []

    unique, seen = [], set()

    for finding in findings:
        key = (finding.get("category"), finding.get("title"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    unique.sort(
        key=lambda f: SEVERITY_ORDER.index(f["severity"])
        if f.get("severity") in SEVERITY_ORDER else len(SEVERITY_ORDER)
    )

    return unique


def summarize_findings(findings):
    """Count findings per severity level."""

    summary = {severity: 0 for severity in SEVERITY_ORDER}

    for finding in findings:
        severity = finding.get("severity")
        if severity in summary:
            summary[severity] += 1

    return summary
