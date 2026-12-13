"""Tests for unified diff parsing, line-citation grounding and static pre-scanning."""

from pr_reviewer.prescan import run_static_prescan
from pr_reviewer.schemas import (
    ReviewFinding,
    Severity,
    filter_grounded_findings,
    parse_diff,
)

SAMPLE_DIFF = """\
diff --git a/infra/main.tf b/infra/main.tf
--- a/infra/main.tf
+++ b/infra/main.tf
@@ -10,4 +10,7 @@ resource "aws_db_instance" "main" {
   engine = "postgres"
+  publicly_accessible = true
+  password = "super-secret-password-123"
 }
diff --git a/app/client.py b/app/client.py
--- a/app/client.py
+++ b/app/client.py
@@ -1,3 +1,6 @@
 import requests
+def fetch(url):
+    try:
+        return requests.get(url, verify=False)
+    except:
+        pass
"""


def test_parse_diff_indexes_stacks_and_exact_line_numbers():
    parsed = parse_diff(SAMPLE_DIFF, pr_title="Add DB and fetcher")
    assert parsed.stacks == ["python", "terraform"]
    files = parsed.file_map()
    assert files["infra/main.tf"].added_lines[11] == "  publicly_accessible = true"
    assert files["infra/main.tf"].added_lines[12] == '  password = "super-secret-password-123"'
    assert 4 in files["app/client.py"].added_lines


def test_static_prescan_catches_high_confidence_defects_at_zero_cost():
    parsed = parse_diff(SAMPLE_DIFF)
    findings = run_static_prescan(parsed)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "STATIC-PUBLIC-DB",
        "STATIC-SECRET",
        "STATIC-TLS-DISABLED",
        "STATIC-BARE-EXCEPT",
    } <= rule_ids


def test_filter_grounded_findings_rejects_hallucinated_lines_and_unretrieved_policies():
    parsed = parse_diff(SAMPLE_DIFF)
    candidates = [
        ReviewFinding(
            rule_id="SEC-002",
            category="security",
            severity=Severity.CRITICAL,
            file_path="infra/main.tf",
            line=11,
            title="Public DB",
            explanation="Public access enabled.",
            recommendation="Set publicly_accessible = false.",
        ),
        ReviewFinding(
            rule_id="SEC-002",
            category="security",
            severity=Severity.HIGH,
            file_path="infra/main.tf",
            line=999,  # hallucinated line
            title="Ghost line",
            explanation="Not in diff.",
            recommendation="N/A",
        ),
        ReviewFinding(
            rule_id="SEC-999",  # unretrieved policy ID
            category="security",
            severity=Severity.HIGH,
            file_path="infra/main.tf",
            line=11,
            title="Invented policy",
            explanation="Made-up rule.",
            recommendation="N/A",
        ),
        ReviewFinding(
            rule_id="STATIC-SECRET",  # static rules bypass policy allowlist
            category="security",
            severity=Severity.CRITICAL,
            file_path="infra/main.tf",
            line=12,
            title="Secret",
            explanation="Hardcoded password.",
            recommendation="Use Key Vault.",
            source="static-prescan",
        ),
    ]
    kept, bad_lines, bad_policies = filter_grounded_findings(
        candidates, parsed, allowed_policy_ids={"SEC-002"}
    )
    assert [f.rule_id for f in kept] == ["SEC-002", "STATIC-SECRET"]
    assert bad_lines == 1
    assert bad_policies == 1
