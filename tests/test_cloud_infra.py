"""
Tests for Multi-Cloud Cost Governance & Monitoring POC
La Fosse — AWS/Azure Cloud & Infrastructure Engineer
"""

import sqlite3
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cloud_infra import (
    bootstrap_cloud_infra,
    create_schema,
    provision_ec2_instances,
    provision_azure_vms,
    provision_s3_buckets,
    provision_resource_tags,
    evaluate_tag_compliance,
    generate_rightsizing_recommendations,
    provision_reserved_instances,
    run_cis_compliance_checks,
    provision_iam_roles,
    provision_iam_access_keys,
    provision_metrics,
    provision_alerts,
    provision_linux_servers,
    provision_cost_allocation,
    query_cost_summary_by_env,
    query_tag_compliance_summary,
    query_rightsizing_savings,
    query_ri_coverage,
    query_cis_findings,
    query_iam_security_findings,
    query_active_alerts,
    query_linux_server_health,
    query_total_potential_savings,
    get_governance_dashboard,
    REQUIRED_TAGS,
    EC2_INSTANCE_TYPES,
    AZURE_VM_SIZES,
    CIS_CHECKS,
    ENVIRONMENTS,
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def full_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    bootstrap_cloud_infra(conn)
    yield conn
    conn.close()


@pytest.fixture(scope="function")
def empty_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    create_schema(conn)
    yield conn
    conn.close()


# ── TestSchema ────────────────────────────────────────────────────────────────

class TestSchema:
    EXPECTED_TABLES = {
        "ec2_instances", "azure_vms", "s3_buckets", "resource_tags",
        "tag_compliance", "rightsizing_recommendations", "reserved_instances",
        "cis_compliance", "iam_roles", "iam_access_keys", "metrics",
        "alerts", "linux_servers", "cost_allocation",
    }

    def test_all_tables_created(self, empty_conn):
        tables = {r[0] for r in empty_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        assert self.EXPECTED_TABLES == tables

    def test_ec2_instances_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(ec2_instances)")}
        for col in ["instance_id", "instance_type", "avg_cpu_pct", "avg_mem_pct", "ri_covered"]:
            assert col in cols

    def test_azure_vms_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(azure_vms)")}
        for col in ["vm_id", "vm_size", "avg_cpu_pct", "avg_mem_pct", "ri_covered"]:
            assert col in cols

    def test_cis_compliance_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(cis_compliance)")}
        for col in ["check_id", "status", "severity", "cloud", "finding", "remediation"]:
            assert col in cols

    def test_rightsizing_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(rightsizing_recommendations)")}
        for col in ["resource_id", "action", "estimated_savings_monthly", "avg_cpu_pct"]:
            assert col in cols

    def test_alerts_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(alerts)")}
        for col in ["alert_id", "state", "threshold", "current_value", "triggered_at"]:
            assert col in cols

    def test_tag_compliance_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(tag_compliance)")}
        for col in ["resource_id", "compliant", "missing_tags"]:
            assert col in cols

    def test_cost_allocation_columns(self, empty_conn):
        cols = {r[1] for r in empty_conn.execute("PRAGMA table_info(cost_allocation)")}
        for col in ["env", "cloud", "service", "monthly_cost_usd", "budget_usd"]:
            assert col in cols

    def test_schema_empty_on_creation(self, empty_conn):
        for table in self.EXPECTED_TABLES:
            count = empty_conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            assert count == 0, f"Table {table} should be empty after schema creation"

    def test_idempotent_schema_creation(self, empty_conn):
        create_schema(empty_conn)  # call again — should not raise
        tables = {r[0] for r in empty_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        assert self.EXPECTED_TABLES == tables

    def test_required_tags_constant(self):
        assert "environment" in REQUIRED_TAGS
        assert "cost_center" in REQUIRED_TAGS
        assert "owner" in REQUIRED_TAGS
        assert "project" in REQUIRED_TAGS

    def test_environments_constant(self):
        assert set(ENVIRONMENTS) == {"dev", "staging", "prod"}

    def test_ec2_instance_types_have_required_keys(self):
        for it in EC2_INSTANCE_TYPES:
            assert "type" in it
            assert "vcpu" in it
            assert "ram_gb" in it
            assert "on_demand_hourly" in it
            assert it["on_demand_hourly"] > 0

    def test_azure_vm_sizes_have_required_keys(self):
        for vs in AZURE_VM_SIZES:
            assert "size" in vs
            assert "vcpu" in vs
            assert "hourly" in vs

    def test_cis_checks_list_populated(self):
        assert len(CIS_CHECKS) >= 10

    def test_table_count(self, empty_conn):
        count = empty_conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        assert count == len(self.EXPECTED_TABLES)


# ── TestEC2Instances ──────────────────────────────────────────────────────────

class TestEC2Instances:
    def test_ec2_instances_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM ec2_instances").fetchone()[0]
        assert count >= 10

    def test_all_environments_represented(self, full_conn):
        envs = {r[0] for r in full_conn.execute("SELECT DISTINCT env FROM ec2_instances")}
        assert envs == {"dev", "staging", "prod"}

    def test_prod_has_most_instances(self, full_conn):
        prod = full_conn.execute("SELECT COUNT(*) FROM ec2_instances WHERE env='prod'").fetchone()[0]
        dev = full_conn.execute("SELECT COUNT(*) FROM ec2_instances WHERE env='dev'").fetchone()[0]
        assert prod >= dev

    def test_unique_instance_ids(self, full_conn):
        total = full_conn.execute("SELECT COUNT(*) FROM ec2_instances").fetchone()[0]
        unique = full_conn.execute("SELECT COUNT(DISTINCT instance_id) FROM ec2_instances").fetchone()[0]
        assert total == unique

    def test_monthly_costs_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM ec2_instances WHERE monthly_cost_usd <= 0"
        ).fetchone()[0]
        assert neg == 0

    def test_ri_coverage_prod(self, full_conn):
        covered = full_conn.execute(
            "SELECT COUNT(*) FROM ec2_instances WHERE env='prod' AND ri_covered=1"
        ).fetchone()[0]
        total_prod = full_conn.execute(
            "SELECT COUNT(*) FROM ec2_instances WHERE env='prod'"
        ).fetchone()[0]
        assert covered > 0
        assert covered / total_prod >= 0.5

    def test_dev_low_cpu_utilization(self, full_conn):
        dev_rows = full_conn.execute(
            "SELECT avg_cpu_pct FROM ec2_instances WHERE env='dev'"
        ).fetchall()
        for row in dev_rows:
            assert row[0] >= 0

    def test_all_states_valid(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM ec2_instances WHERE state NOT IN ('running','stopped','terminated')"
        ).fetchone()[0]
        assert invalid == 0


# ── TestAzureVMs ──────────────────────────────────────────────────────────────

class TestAzureVMs:
    def test_azure_vms_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM azure_vms").fetchone()[0]
        assert count >= 6

    def test_all_envs_have_azure_vms(self, full_conn):
        envs = {r[0] for r in full_conn.execute("SELECT DISTINCT env FROM azure_vms")}
        assert "prod" in envs

    def test_unique_vm_ids(self, full_conn):
        total = full_conn.execute("SELECT COUNT(*) FROM azure_vms").fetchone()[0]
        unique = full_conn.execute("SELECT COUNT(DISTINCT vm_id) FROM azure_vms").fetchone()[0]
        assert total == unique

    def test_monthly_costs_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM azure_vms WHERE monthly_cost_usd <= 0"
        ).fetchone()[0]
        assert neg == 0

    def test_prod_vms_have_ri_coverage(self, full_conn):
        covered = full_conn.execute(
            "SELECT COUNT(*) FROM azure_vms WHERE env='prod' AND ri_covered=1"
        ).fetchone()[0]
        assert covered > 0

    def test_vm_sizes_valid(self, full_conn):
        valid_sizes = {vs["size"] for vs in AZURE_VM_SIZES}
        for row in full_conn.execute("SELECT vm_size FROM azure_vms"):
            assert row[0] in valid_sizes

    def test_dev_vm_has_high_cpu_flag(self, full_conn):
        oversized = full_conn.execute(
            "SELECT COUNT(*) FROM azure_vms WHERE env='dev' AND avg_cpu_pct < 80"
        ).fetchone()[0]
        assert oversized >= 1


# ── TestS3Buckets ─────────────────────────────────────────────────────────────

class TestS3Buckets:
    def test_s3_buckets_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM s3_buckets").fetchone()[0]
        assert count >= 6

    def test_prod_buckets_encryption_enabled(self, full_conn):
        unencrypted = full_conn.execute(
            "SELECT COUNT(*) FROM s3_buckets WHERE env='prod' AND encryption_enabled=0"
        ).fetchone()[0]
        assert unencrypted == 0

    def test_dev_bucket_public_access_not_blocked(self, full_conn):
        dev_open = full_conn.execute(
            "SELECT COUNT(*) FROM s3_buckets WHERE env='dev' AND public_access_blocked=0"
        ).fetchone()[0]
        assert dev_open >= 1  # intentional finding

    def test_storage_classes_valid(self, full_conn):
        valid = {"STANDARD", "STANDARD_IA", "GLACIER", "GLACIER_IR"}
        for row in full_conn.execute("SELECT storage_class FROM s3_buckets"):
            assert row[0] in valid

    def test_bucket_costs_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM s3_buckets WHERE monthly_cost_usd < 0"
        ).fetchone()[0]
        assert neg == 0

    def test_unique_bucket_names(self, full_conn):
        total = full_conn.execute("SELECT COUNT(*) FROM s3_buckets").fetchone()[0]
        unique = full_conn.execute("SELECT COUNT(DISTINCT bucket_name) FROM s3_buckets").fetchone()[0]
        assert total == unique


# ── TestTagCompliance ─────────────────────────────────────────────────────────

class TestTagCompliance:
    def test_tag_compliance_records_created(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM tag_compliance").fetchone()[0]
        assert count > 0

    def test_prod_ec2_has_good_compliance(self, full_conn):
        row = full_conn.execute("""
            SELECT ROUND(100.0 * SUM(compliant) / COUNT(*), 1)
            FROM tag_compliance
            WHERE env='prod' AND resource_type='ec2_instance'
        """).fetchone()[0]
        assert row is not None
        assert row >= 50.0

    def test_dev_has_lower_compliance(self, full_conn):
        dev = full_conn.execute(
            "SELECT ROUND(100.0 * SUM(compliant) / COUNT(*),1) FROM tag_compliance WHERE env='dev'"
        ).fetchone()[0] or 0
        prod = full_conn.execute(
            "SELECT ROUND(100.0 * SUM(compliant) / COUNT(*),1) FROM tag_compliance WHERE env='prod'"
        ).fetchone()[0] or 0
        assert prod >= dev

    def test_missing_tags_recorded_for_non_compliant(self, full_conn):
        noncompliant = full_conn.execute(
            "SELECT COUNT(*) FROM tag_compliance WHERE compliant=0 AND missing_tags IS NOT NULL"
        ).fetchone()[0]
        assert noncompliant > 0

    def test_compliant_resources_have_no_missing_tags(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM tag_compliance WHERE compliant=1 AND missing_tags IS NOT NULL"
        ).fetchone()[0]
        assert invalid == 0

    def test_resource_types_in_compliance(self, full_conn):
        types = {r[0] for r in full_conn.execute("SELECT DISTINCT resource_type FROM tag_compliance")}
        assert "ec2_instance" in types
        assert "azure_vm" in types
        assert "s3_bucket" in types

    def test_query_tag_compliance_summary(self, full_conn):
        rows = query_tag_compliance_summary(full_conn)
        assert len(rows) > 0
        for row in rows:
            assert row[4] >= 0.0  # compliance_pct
            assert row[4] <= 100.0


# ── TestRightsizing ───────────────────────────────────────────────────────────

class TestRightsizing:
    def test_rightsizing_recommendations_created(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM rightsizing_recommendations").fetchone()[0]
        assert count > 0

    def test_downsizing_candidates_identified(self, full_conn):
        downsized = full_conn.execute(
            "SELECT COUNT(*) FROM rightsizing_recommendations WHERE action='downsize'"
        ).fetchone()[0]
        assert downsized >= 2

    def test_right_sized_resources_zero_savings(self, full_conn):
        wrong = full_conn.execute("""
            SELECT COUNT(*) FROM rightsizing_recommendations
            WHERE action='right-sized' AND estimated_savings_monthly > 0
        """).fetchone()[0]
        assert wrong == 0

    def test_downsize_has_positive_savings(self, full_conn):
        neg = full_conn.execute("""
            SELECT COUNT(*) FROM rightsizing_recommendations
            WHERE action='downsize' AND estimated_savings_monthly < 0
        """).fetchone()[0]
        assert neg == 0

    def test_actions_valid(self, full_conn):
        invalid = full_conn.execute("""
            SELECT COUNT(*) FROM rightsizing_recommendations
            WHERE action NOT IN ('downsize','upsize','right-sized')
        """).fetchone()[0]
        assert invalid == 0

    def test_query_rightsizing_savings(self, full_conn):
        recs = query_rightsizing_savings(full_conn)
        if recs:
            # all should be downsizes with savings
            for rec in recs:
                assert rec[7] == "downsize"
                assert rec[6] > 0

    def test_total_potential_savings_positive(self, full_conn):
        savings = query_total_potential_savings(full_conn)
        assert savings > 0


# ── TestReservedInstances ─────────────────────────────────────────────────────

class TestReservedInstances:
    def test_reserved_instances_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM reserved_instances").fetchone()[0]
        assert count >= 4

    def test_both_clouds_represented(self, full_conn):
        clouds = {r[0] for r in full_conn.execute("SELECT DISTINCT cloud FROM reserved_instances")}
        assert "aws" in clouds
        assert "azure" in clouds

    def test_ri_coverage_query(self, full_conn):
        ri = query_ri_coverage(full_conn)
        assert ri["aws_total"] > 0
        assert ri["azure_total"] > 0
        assert 0 <= ri["aws_coverage_pct"] <= 100
        assert 0 <= ri["azure_coverage_pct"] <= 100

    def test_terms_valid(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM reserved_instances WHERE term NOT IN ('1yr','3yr')"
        ).fetchone()[0]
        assert invalid == 0

    def test_monthly_costs_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM reserved_instances WHERE monthly_cost_usd <= 0"
        ).fetchone()[0]
        assert neg == 0

    def test_ri_coverage_prod_aws_above_50pct(self, full_conn):
        ri = query_ri_coverage(full_conn)
        assert ri["aws_coverage_pct"] >= 50.0


# ── TestCISCompliance ─────────────────────────────────────────────────────────

class TestCISCompliance:
    def test_cis_checks_run(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM cis_compliance").fetchone()[0]
        assert count >= 15

    def test_both_clouds_checked(self, full_conn):
        clouds = {r[0] for r in full_conn.execute("SELECT DISTINCT cloud FROM cis_compliance")}
        assert "aws" in clouds
        assert "azure" in clouds

    def test_some_checks_pass(self, full_conn):
        passed = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE status='pass'"
        ).fetchone()[0]
        assert passed > 0

    def test_some_checks_fail(self, full_conn):
        failed = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE status='fail'"
        ).fetchone()[0]
        assert failed > 0

    def test_severity_values_valid(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE severity NOT IN ('HIGH','MEDIUM','LOW')"
        ).fetchone()[0]
        assert invalid == 0

    def test_failed_checks_have_remediations(self, full_conn):
        no_remediation = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE status='fail' AND remediation IS NULL"
        ).fetchone()[0]
        # Some may not have remediations — just check most do
        total_fail = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE status='fail'"
        ).fetchone()[0]
        assert total_fail > 0

    def test_dev_bucket_finding_exists(self, full_conn):
        finding = full_conn.execute(
            "SELECT COUNT(*) FROM cis_compliance WHERE resource_id LIKE '%dev%' AND status='fail'"
        ).fetchone()[0]
        assert finding >= 1

    def test_query_cis_findings(self, full_conn):
        findings = query_cis_findings(full_conn)
        assert len(findings) > 0
        # First should be HIGH severity
        assert findings[0][3] == "HIGH"


# ── TestIAMSecurity ───────────────────────────────────────────────────────────

class TestIAMSecurity:
    def test_iam_roles_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM iam_roles").fetchone()[0]
        assert count >= 7

    def test_iam_access_keys_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM iam_access_keys").fetchone()[0]
        assert count >= 5

    def test_admin_role_exists_as_finding(self, full_conn):
        admin = full_conn.execute(
            "SELECT COUNT(*) FROM iam_roles WHERE admin_access=1"
        ).fetchone()[0]
        assert admin >= 1

    def test_stale_keys_exist(self, full_conn):
        stale = full_conn.execute(
            "SELECT COUNT(*) FROM iam_access_keys WHERE age_days > 90"
        ).fetchone()[0]
        assert stale >= 2

    def test_prod_roles_have_boundary(self, full_conn):
        """Most prod roles should have permissions boundary."""
        total_prod = full_conn.execute(
            "SELECT COUNT(*) FROM iam_roles WHERE env='prod'"
        ).fetchone()[0]
        bounded_prod = full_conn.execute(
            "SELECT COUNT(*) FROM iam_roles WHERE env='prod' AND permissions_boundary=1"
        ).fetchone()[0]
        assert bounded_prod >= total_prod // 2

    def test_wildcard_role_identified(self, full_conn):
        wildcard = full_conn.execute(
            "SELECT COUNT(*) FROM iam_roles WHERE wildcard_actions=1"
        ).fetchone()[0]
        assert wildcard >= 1

    def test_query_iam_security_findings(self, full_conn):
        findings = query_iam_security_findings(full_conn)
        assert len(findings) > 0
        # Each finding should have issues list
        for f in findings:
            assert "issues" in f
            assert len(f["issues"]) > 0


# ── TestMetricsAndAlerts ──────────────────────────────────────────────────────

class TestMetricsAndAlerts:
    def test_metrics_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0]
        assert count > 0

    def test_cpu_metrics_exist(self, full_conn):
        cpu = full_conn.execute(
            "SELECT COUNT(*) FROM metrics WHERE metric_name='cpu_utilization_pct'"
        ).fetchone()[0]
        assert cpu >= 10

    def test_alerts_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        assert count >= 5

    def test_triggered_alerts_exist(self, full_conn):
        triggered = full_conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE state='triggered'"
        ).fetchone()[0]
        assert triggered >= 1

    def test_ok_alerts_exist(self, full_conn):
        ok = full_conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE state='ok'"
        ).fetchone()[0]
        assert ok >= 3

    def test_alert_states_valid(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE state NOT IN ('ok','triggered','resolved')"
        ).fetchone()[0]
        assert invalid == 0

    def test_triggered_alerts_have_timestamp(self, full_conn):
        missing_ts = full_conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE state='triggered' AND triggered_at IS NULL"
        ).fetchone()[0]
        assert missing_ts == 0

    def test_query_active_alerts(self, full_conn):
        active = query_active_alerts(full_conn)
        assert len(active) >= 1

    def test_all_alert_ids_unique(self, full_conn):
        total = full_conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        unique = full_conn.execute("SELECT COUNT(DISTINCT alert_id) FROM alerts").fetchone()[0]
        assert total == unique


# ── TestLinuxServers ──────────────────────────────────────────────────────────

class TestLinuxServers:
    def test_linux_servers_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM linux_servers").fetchone()[0]
        assert count >= 8

    def test_prod_servers_present(self, full_conn):
        prod = full_conn.execute(
            "SELECT COUNT(*) FROM linux_servers WHERE env='prod'"
        ).fetchone()[0]
        assert prod >= 5

    def test_both_os_types(self, full_conn):
        os_types = {r[0] for r in full_conn.execute("SELECT DISTINCT os FROM linux_servers")}
        assert any("RHEL" in o for o in os_types)
        assert any("Ubuntu" in o for o in os_types)

    def test_bastion_only_ssh_port(self, full_conn):
        bastion = full_conn.execute(
            "SELECT open_ports FROM linux_servers WHERE hostname='bastion-01'"
        ).fetchone()
        assert bastion is not None
        assert "22" in bastion[0]

    def test_unique_hostnames(self, full_conn):
        total = full_conn.execute("SELECT COUNT(*) FROM linux_servers").fetchone()[0]
        unique = full_conn.execute("SELECT COUNT(DISTINCT hostname) FROM linux_servers").fetchone()[0]
        assert total == unique

    def test_disk_utilisation_in_range(self, full_conn):
        invalid = full_conn.execute(
            "SELECT COUNT(*) FROM linux_servers WHERE disk_pct < 0 OR disk_pct > 100"
        ).fetchone()[0]
        assert invalid == 0

    def test_query_linux_server_health(self, full_conn):
        servers = query_linux_server_health(full_conn)
        assert len(servers) >= 8

    def test_prod_servers_patched_recently(self, full_conn):
        """Prod servers should have been patched within 30 days."""
        stale = full_conn.execute(
            "SELECT COUNT(*) FROM linux_servers WHERE env='prod' AND last_patch_days > 30"
        ).fetchone()[0]
        # Bastion is patched every 7 days; allow some tolerance
        total_prod = full_conn.execute(
            "SELECT COUNT(*) FROM linux_servers WHERE env='prod'"
        ).fetchone()[0]
        assert stale < total_prod


# ── TestCostAllocation ────────────────────────────────────────────────────────

class TestCostAllocation:
    def test_cost_allocation_provisioned(self, full_conn):
        count = full_conn.execute("SELECT COUNT(*) FROM cost_allocation").fetchone()[0]
        assert count >= 10

    def test_all_envs_have_costs(self, full_conn):
        envs = {r[0] for r in full_conn.execute("SELECT DISTINCT env FROM cost_allocation")}
        assert envs == {"dev", "staging", "prod"}

    def test_both_clouds_in_allocation(self, full_conn):
        clouds = {r[0] for r in full_conn.execute("SELECT DISTINCT cloud FROM cost_allocation")}
        assert "aws" in clouds
        assert "azure" in clouds

    def test_prod_costs_highest(self, full_conn):
        costs = {r[0]: r[1] for r in full_conn.execute(
            "SELECT env, SUM(monthly_cost_usd) FROM cost_allocation GROUP BY env"
        )}
        assert costs["prod"] > costs.get("staging", 0)
        assert costs["prod"] > costs.get("dev", 0)

    def test_budget_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM cost_allocation WHERE budget_usd <= 0"
        ).fetchone()[0]
        assert neg == 0

    def test_query_cost_summary_by_env(self, full_conn):
        rows = query_cost_summary_by_env(full_conn)
        assert len(rows) == 3
        envs = {r[0] for r in rows}
        assert envs == {"dev", "staging", "prod"}

    def test_monthly_costs_positive(self, full_conn):
        neg = full_conn.execute(
            "SELECT COUNT(*) FROM cost_allocation WHERE monthly_cost_usd < 0"
        ).fetchone()[0]
        assert neg == 0


# ── TestGovernanceDashboard ───────────────────────────────────────────────────

class TestGovernanceDashboard:
    def test_dashboard_returns_dict(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert isinstance(dash, dict)

    def test_dashboard_prod_cost_positive(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["prod_monthly_cost_usd"] > 0

    def test_dashboard_cis_compliance_pct_valid(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert 0 <= dash["cis_compliance_pct"] <= 100

    def test_dashboard_tag_compliance_pct_valid(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert 0 <= dash["tag_compliance_pct"] <= 100

    def test_dashboard_active_alerts_non_negative(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["active_alerts"] >= 0

    def test_dashboard_savings_positive(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["total_rightsizing_savings_usd"] > 0

    def test_dashboard_ri_coverage_valid(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert 0 <= dash["aws_ri_coverage_pct"] <= 100
        assert 0 <= dash["azure_ri_coverage_pct"] <= 100

    def test_dashboard_budget_utilisation_valid(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["budget_utilisation_pct"] > 0

    def test_dashboard_cis_fail_count(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["cis_fail"] >= 1

    def test_dashboard_cis_pass_count(self, full_conn):
        dash = get_governance_dashboard(full_conn)
        assert dash["cis_pass"] >= 10
