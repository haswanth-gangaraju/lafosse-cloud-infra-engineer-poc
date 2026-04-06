"""
Multi-Cloud Cost Governance & Monitoring POC
La Fosse — AWS/Azure Cloud & Infrastructure Engineer

Demonstrates:
- AWS + Azure resource inventory with cost allocation
- Resource tagging compliance and FinOps governance
- Rightsizing recommendations (EC2 + VM)
- Reserved Instance coverage analysis (Dev/Staging/Prod)
- CIS Benchmark compliance checks
- IAM security finding detection
- Datadog-style metric alerts
- Linux server health monitoring
"""

import sqlite3
from datetime import datetime, timedelta
import random

# ── Domain constants ──────────────────────────────────────────────────────────

ENVIRONMENTS = ["dev", "staging", "prod"]

AWS_REGIONS = ["eu-west-2", "eu-west-1", "us-east-1"]
AZURE_REGIONS = ["uksouth", "ukwest", "westeurope"]

EC2_INSTANCE_TYPES = [
    {"type": "t3.micro",   "vcpu": 2,  "ram_gb": 1,   "on_demand_hourly": 0.0116},
    {"type": "t3.small",   "vcpu": 2,  "ram_gb": 2,   "on_demand_hourly": 0.0232},
    {"type": "t3.medium",  "vcpu": 2,  "ram_gb": 4,   "on_demand_hourly": 0.0464},
    {"type": "t3.large",   "vcpu": 2,  "ram_gb": 8,   "on_demand_hourly": 0.0928},
    {"type": "m5.large",   "vcpu": 2,  "ram_gb": 8,   "on_demand_hourly": 0.107},
    {"type": "m5.xlarge",  "vcpu": 4,  "ram_gb": 16,  "on_demand_hourly": 0.214},
    {"type": "m5.2xlarge", "vcpu": 8,  "ram_gb": 32,  "on_demand_hourly": 0.428},
    {"type": "c5.large",   "vcpu": 2,  "ram_gb": 4,   "on_demand_hourly": 0.097},
    {"type": "c5.xlarge",  "vcpu": 4,  "ram_gb": 8,   "on_demand_hourly": 0.194},
    {"type": "r5.large",   "vcpu": 2,  "ram_gb": 16,  "on_demand_hourly": 0.144},
]

AZURE_VM_SIZES = [
    {"size": "Standard_B1s",   "vcpu": 1,  "ram_gb": 1,   "hourly": 0.0196},
    {"size": "Standard_B2s",   "vcpu": 2,  "ram_gb": 4,   "hourly": 0.0392},
    {"size": "Standard_D2s_v3","vcpu": 2,  "ram_gb": 8,   "hourly": 0.107},
    {"size": "Standard_D4s_v3","vcpu": 4,  "ram_gb": 16,  "hourly": 0.214},
    {"size": "Standard_D8s_v3","vcpu": 8,  "ram_gb": 32,  "hourly": 0.428},
    {"size": "Standard_F4s_v2","vcpu": 4,  "ram_gb": 8,   "hourly": 0.19},
    {"size": "Standard_E4s_v3","vcpu": 4,  "ram_gb": 32,  "hourly": 0.302},
]

S3_STORAGE_CLASSES = ["STANDARD", "STANDARD_IA", "GLACIER", "GLACIER_IR"]
AZURE_STORAGE_TIERS = ["Hot", "Cool", "Archive"]

REQUIRED_TAGS = ["environment", "cost_center", "owner", "project"]

CIS_CHECKS = [
    "iam_root_access_key_absence",
    "iam_mfa_enabled_for_console_users",
    "iam_access_key_rotation_90_days",
    "s3_bucket_public_access_blocked",
    "s3_bucket_encryption_enabled",
    "vpc_flow_logs_enabled",
    "vpc_default_sg_restricts_all",
    "cloudtrail_enabled_all_regions",
    "cloudwatch_log_group_retention",
    "rds_encryption_at_rest",
    "rds_multi_az_enabled",
    "ec2_ebs_encryption_by_default",
    "iam_password_policy_strong",
    "azure_nsg_restrict_rdp",
    "azure_nsg_restrict_ssh",
    "azure_storage_https_only",
    "azure_keyvault_purge_protection",
    "azure_monitor_diagnostic_settings",
]

RI_TERM_OPTIONS = ["1yr", "3yr"]
RI_PAYMENT_OPTIONS = ["no_upfront", "partial_upfront", "all_upfront"]

METRIC_NAMES = [
    "cpu_utilization_pct",
    "memory_utilization_pct",
    "disk_io_read_iops",
    "disk_io_write_iops",
    "network_in_bytes",
    "network_out_bytes",
    "load_average_1m",
    "ec2_status_check_failed",
    "rds_connections",
    "rds_free_storage_bytes",
]

LINUX_SERVERS = [
    {"hostname": "web-01-prod", "os": "RHEL 8.6",   "env": "prod"},
    {"hostname": "web-02-prod", "os": "RHEL 8.6",   "env": "prod"},
    {"hostname": "api-01-prod", "os": "Ubuntu 22.04","env": "prod"},
    {"hostname": "api-02-prod", "os": "Ubuntu 22.04","env": "prod"},
    {"hostname": "db-01-prod",  "os": "RHEL 8.6",   "env": "prod"},
    {"hostname": "web-01-stg",  "os": "Ubuntu 22.04","env": "staging"},
    {"hostname": "api-01-stg",  "os": "Ubuntu 22.04","env": "staging"},
    {"hostname": "dev-01",      "os": "Ubuntu 22.04","env": "dev"},
    {"hostname": "dev-02",      "os": "Ubuntu 22.04","env": "dev"},
    {"hostname": "bastion-01",  "os": "RHEL 8.6",   "env": "prod"},
]

IAM_ACTIONS = [
    "s3:PutObject", "s3:GetObject", "s3:DeleteObject",
    "ec2:RunInstances", "ec2:TerminateInstances", "ec2:StopInstances",
    "iam:CreateUser", "iam:AttachRolePolicy", "iam:CreateRole",
    "rds:CreateDBInstance", "rds:DeleteDBInstance",
    "lambda:InvokeFunction", "lambda:CreateFunction",
    "cloudwatch:PutMetricData", "secretsmanager:GetSecretValue",
]

# ── Schema ────────────────────────────────────────────────────────────────────

def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    -- AWS EC2 instances
    CREATE TABLE IF NOT EXISTS ec2_instances (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        instance_id TEXT NOT NULL UNIQUE,
        name        TEXT NOT NULL,
        env         TEXT NOT NULL,
        region      TEXT NOT NULL,
        instance_type TEXT NOT NULL,
        vcpu        INTEGER NOT NULL,
        ram_gb      INTEGER NOT NULL,
        state       TEXT NOT NULL DEFAULT 'running',
        avg_cpu_pct REAL NOT NULL DEFAULT 0.0,
        avg_mem_pct REAL NOT NULL DEFAULT 0.0,
        monthly_cost_usd REAL NOT NULL DEFAULT 0.0,
        ri_covered  INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT NOT NULL
    );

    -- Azure VMs
    CREATE TABLE IF NOT EXISTS azure_vms (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        vm_id       TEXT NOT NULL UNIQUE,
        name        TEXT NOT NULL,
        env         TEXT NOT NULL,
        region      TEXT NOT NULL,
        vm_size     TEXT NOT NULL,
        vcpu        INTEGER NOT NULL,
        ram_gb      INTEGER NOT NULL,
        state       TEXT NOT NULL DEFAULT 'running',
        avg_cpu_pct REAL NOT NULL DEFAULT 0.0,
        avg_mem_pct REAL NOT NULL DEFAULT 0.0,
        monthly_cost_usd REAL NOT NULL DEFAULT 0.0,
        ri_covered  INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT NOT NULL
    );

    -- S3 buckets
    CREATE TABLE IF NOT EXISTS s3_buckets (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        bucket_name TEXT NOT NULL UNIQUE,
        env         TEXT NOT NULL,
        region      TEXT NOT NULL,
        storage_class TEXT NOT NULL,
        size_gb     REAL NOT NULL DEFAULT 0.0,
        monthly_cost_usd REAL NOT NULL DEFAULT 0.0,
        public_access_blocked INTEGER NOT NULL DEFAULT 1,
        encryption_enabled    INTEGER NOT NULL DEFAULT 1,
        created_at  TEXT NOT NULL
    );

    -- Resource tags
    CREATE TABLE IF NOT EXISTS resource_tags (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        tag_key     TEXT NOT NULL,
        tag_value   TEXT NOT NULL,
        UNIQUE(resource_id, tag_key)
    );

    -- Tag compliance
    CREATE TABLE IF NOT EXISTS tag_compliance (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        env         TEXT NOT NULL,
        compliant   INTEGER NOT NULL DEFAULT 0,
        missing_tags TEXT,
        checked_at  TEXT NOT NULL
    );

    -- Rightsizing recommendations
    CREATE TABLE IF NOT EXISTS rightsizing_recommendations (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        current_type TEXT NOT NULL,
        recommended_type TEXT,
        current_cost_monthly REAL NOT NULL,
        estimated_savings_monthly REAL NOT NULL DEFAULT 0.0,
        avg_cpu_pct REAL NOT NULL,
        avg_mem_pct REAL NOT NULL,
        action      TEXT NOT NULL,
        env         TEXT NOT NULL,
        created_at  TEXT NOT NULL
    );

    -- Reserved Instance inventory
    CREATE TABLE IF NOT EXISTS reserved_instances (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        ri_id       TEXT NOT NULL UNIQUE,
        cloud       TEXT NOT NULL,
        instance_type TEXT NOT NULL,
        region      TEXT NOT NULL,
        term        TEXT NOT NULL,
        payment_option TEXT NOT NULL,
        quantity    INTEGER NOT NULL DEFAULT 1,
        monthly_cost_usd REAL NOT NULL,
        expiry_date TEXT NOT NULL,
        created_at  TEXT NOT NULL
    );

    -- CIS benchmark compliance checks
    CREATE TABLE IF NOT EXISTS cis_compliance (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        check_id    TEXT NOT NULL,
        check_name  TEXT NOT NULL,
        cloud       TEXT NOT NULL,
        status      TEXT NOT NULL,
        severity    TEXT NOT NULL,
        resource_id TEXT,
        finding     TEXT,
        remediation TEXT,
        checked_at  TEXT NOT NULL
    );

    -- IAM roles and policies
    CREATE TABLE IF NOT EXISTS iam_roles (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        role_id     TEXT NOT NULL UNIQUE,
        role_name   TEXT NOT NULL,
        cloud       TEXT NOT NULL,
        env         TEXT NOT NULL,
        permissions_boundary INTEGER NOT NULL DEFAULT 0,
        last_used_days INTEGER NOT NULL DEFAULT 0,
        admin_access INTEGER NOT NULL DEFAULT 0,
        wildcard_actions INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT NOT NULL
    );

    -- IAM access keys
    CREATE TABLE IF NOT EXISTS iam_access_keys (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        key_id      TEXT NOT NULL UNIQUE,
        username    TEXT NOT NULL,
        env         TEXT NOT NULL,
        age_days    INTEGER NOT NULL DEFAULT 0,
        last_used_days INTEGER NOT NULL DEFAULT 0,
        active      INTEGER NOT NULL DEFAULT 1,
        created_at  TEXT NOT NULL
    );

    -- Metrics (Datadog-style)
    CREATE TABLE IF NOT EXISTS metrics (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        metric_name TEXT NOT NULL,
        value       REAL NOT NULL,
        unit        TEXT NOT NULL DEFAULT 'count',
        env         TEXT NOT NULL,
        timestamp   TEXT NOT NULL
    );

    -- Alerts
    CREATE TABLE IF NOT EXISTS alerts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id    TEXT NOT NULL UNIQUE,
        alert_name  TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        metric_name TEXT NOT NULL,
        threshold   REAL NOT NULL,
        operator    TEXT NOT NULL DEFAULT '>',
        current_value REAL NOT NULL,
        state       TEXT NOT NULL DEFAULT 'ok',
        env         TEXT NOT NULL,
        triggered_at TEXT,
        resolved_at  TEXT,
        created_at  TEXT NOT NULL
    );

    -- Linux server health
    CREATE TABLE IF NOT EXISTS linux_servers (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        hostname    TEXT NOT NULL UNIQUE,
        os          TEXT NOT NULL,
        env         TEXT NOT NULL,
        cpu_pct     REAL NOT NULL DEFAULT 0.0,
        mem_pct     REAL NOT NULL DEFAULT 0.0,
        disk_pct    REAL NOT NULL DEFAULT 0.0,
        load_avg    REAL NOT NULL DEFAULT 0.0,
        open_ports  TEXT NOT NULL DEFAULT '',
        last_patch_days INTEGER NOT NULL DEFAULT 0,
        cron_jobs   INTEGER NOT NULL DEFAULT 0,
        services_running INTEGER NOT NULL DEFAULT 0,
        checked_at  TEXT NOT NULL
    );

    -- Cost allocation summary
    CREATE TABLE IF NOT EXISTS cost_allocation (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        env         TEXT NOT NULL,
        cloud       TEXT NOT NULL,
        service     TEXT NOT NULL,
        monthly_cost_usd REAL NOT NULL DEFAULT 0.0,
        budget_usd  REAL NOT NULL DEFAULT 0.0,
        period      TEXT NOT NULL,
        UNIQUE(env, cloud, service, period)
    );
    """)
    conn.commit()


# ── Provisioning ──────────────────────────────────────────────────────────────

def provision_ec2_instances(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    instances = []
    counters = {"dev": 0, "staging": 0, "prod": 0}
    configs = [
        ("dev",     "t3.micro",   True,  85.0, 20.0),
        ("dev",     "t3.small",   False, 45.0, 55.0),
        ("dev",     "t3.medium",  False, 12.0, 30.0),
        ("staging", "t3.medium",  True,  60.0, 65.0),
        ("staging", "m5.large",   False, 35.0, 48.0),
        ("staging", "m5.large",   False, 28.0, 40.0),
        ("prod",    "m5.xlarge",  True,  72.0, 78.0),
        ("prod",    "m5.xlarge",  True,  68.0, 74.0),
        ("prod",    "c5.large",   True,  55.0, 42.0),
        ("prod",    "c5.xlarge",  True,  48.0, 38.0),
        ("prod",    "r5.large",   True,  38.0, 82.0),
        ("prod",    "m5.2xlarge", False, 8.0,  22.0),
    ]
    for env, itype, ri_covered, avg_cpu, avg_mem in configs:
        counters[env] += 1
        it = next(i for i in EC2_INSTANCE_TYPES if i["type"] == itype)
        monthly = it["on_demand_hourly"] * 24 * 30
        iid = f"i-{env[:1]}{counters[env]:04d}abcd"
        instances.append((
            iid, f"ec2-{env}-{counters[env]:02d}", env,
            AWS_REGIONS[0] if env == "prod" else AWS_REGIONS[1],
            itype, it["vcpu"], it["ram_gb"], "running",
            avg_cpu, avg_mem, round(monthly, 2),
            1 if ri_covered else 0, now
        ))
    conn.executemany("""
        INSERT OR IGNORE INTO ec2_instances
        (instance_id,name,env,region,instance_type,vcpu,ram_gb,state,
         avg_cpu_pct,avg_mem_pct,monthly_cost_usd,ri_covered,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, instances)
    conn.commit()


def provision_azure_vms(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    vms = []
    counters = {"dev": 0, "staging": 0, "prod": 0}
    configs = [
        ("dev",     "Standard_B1s",    False, 75.0, 18.0),
        ("dev",     "Standard_B2s",    False, 40.0, 52.0),
        ("staging", "Standard_D2s_v3", True,  55.0, 60.0),
        ("staging", "Standard_D4s_v3", False, 20.0, 35.0),
        ("prod",    "Standard_D4s_v3", True,  65.0, 70.0),
        ("prod",    "Standard_D4s_v3", True,  60.0, 65.0),
        ("prod",    "Standard_F4s_v2", True,  50.0, 45.0),
        ("prod",    "Standard_D8s_v3", False, 6.0,  18.0),
    ]
    for env, vsize, ri_covered, avg_cpu, avg_mem in configs:
        counters[env] += 1
        vs = next(v for v in AZURE_VM_SIZES if v["size"] == vsize)
        monthly = vs["hourly"] * 24 * 30
        vmid = f"vm-{env[:1]}{counters[env]:04d}"
        vms.append((
            vmid, f"azure-vm-{env}-{counters[env]:02d}", env,
            AZURE_REGIONS[0] if env == "prod" else AZURE_REGIONS[1],
            vsize, vs["vcpu"], vs["ram_gb"], "running",
            avg_cpu, avg_mem, round(monthly, 2),
            1 if ri_covered else 0, now
        ))
    conn.executemany("""
        INSERT OR IGNORE INTO azure_vms
        (vm_id,name,env,region,vm_size,vcpu,ram_gb,state,
         avg_cpu_pct,avg_mem_pct,monthly_cost_usd,ri_covered,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, vms)
    conn.commit()


def provision_s3_buckets(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    buckets = [
        ("app-assets-prod",     "prod",    "eu-west-2", "STANDARD",    850.0,  True,  True),
        ("data-lake-prod",      "prod",    "eu-west-2", "STANDARD",    4200.0, True,  True),
        ("logs-archive-prod",   "prod",    "eu-west-2", "GLACIER",     12000.0,True,  True),
        ("backups-prod",        "prod",    "eu-west-2", "STANDARD_IA", 3500.0, True,  True),
        ("app-assets-staging",  "staging", "eu-west-1", "STANDARD",    120.0,  True,  True),
        ("app-assets-dev",      "dev",     "eu-west-1", "STANDARD",    45.0,   False, False),
        ("reports-prod",        "prod",    "eu-west-2", "STANDARD",    220.0,  True,  True),
        ("static-content",      "prod",    "eu-west-2", "STANDARD",    380.0,  True,  True),
    ]
    rows = []
    for name, env, region, sc, size_gb, pub_blocked, enc in buckets:
        gb_cost = {"STANDARD": 0.023, "STANDARD_IA": 0.0125, "GLACIER": 0.004, "GLACIER_IR": 0.01}
        monthly = round(size_gb * gb_cost[sc], 2)
        rows.append((name, env, region, sc, size_gb, monthly,
                     1 if pub_blocked else 0, 1 if enc else 0, now))
    conn.executemany("""
        INSERT OR IGNORE INTO s3_buckets
        (bucket_name,env,region,storage_class,size_gb,monthly_cost_usd,
         public_access_blocked,encryption_enabled,created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, rows)
    conn.commit()


def provision_resource_tags(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    tags = []

    # Tag EC2 instances — dev intentionally missing some tags
    for row in conn.execute("SELECT instance_id, env FROM ec2_instances"):
        iid, env = row
        tags.append((iid, "ec2_instance", "environment", env))
        tags.append((iid, "ec2_instance", "cost_center", f"cc-{env}-001"))
        if env != "dev" or "01" not in iid:
            tags.append((iid, "ec2_instance", "owner", "cloud-team@company.com"))
        if env == "prod":
            tags.append((iid, "ec2_instance", "project", "platform-core"))

    # Tag Azure VMs — staging missing project tags
    for row in conn.execute("SELECT vm_id, env FROM azure_vms"):
        vmid, env = row
        tags.append((vmid, "azure_vm", "environment", env))
        tags.append((vmid, "azure_vm", "cost_center", f"cc-azure-{env}"))
        if env == "prod":
            tags.append((vmid, "azure_vm", "owner", "azure-team@company.com"))
            tags.append((vmid, "azure_vm", "project", "azure-platform"))

    # Tag S3 buckets — prod fully tagged, dev not
    for row in conn.execute("SELECT bucket_name, env FROM s3_buckets"):
        bname, env = row
        tags.append((bname, "s3_bucket", "environment", env))
        if env == "prod":
            tags.append((bname, "s3_bucket", "cost_center", "cc-storage-prod"))
            tags.append((bname, "s3_bucket", "owner", "storage-team@company.com"))
            tags.append((bname, "s3_bucket", "project", "platform-core"))

    conn.executemany("""
        INSERT OR IGNORE INTO resource_tags (resource_id,resource_type,tag_key,tag_value)
        VALUES (?,?,?,?)
    """, tags)
    conn.commit()


def evaluate_tag_compliance(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    rows = []

    def check_resource(rid, rtype, env):
        present = {r[0] for r in conn.execute(
            "SELECT tag_key FROM resource_tags WHERE resource_id=? AND resource_type=?",
            (rid, rtype)
        )}
        missing = [t for t in REQUIRED_TAGS if t not in present]
        rows.append((rid, rtype, env, 1 if not missing else 0,
                     ",".join(missing) if missing else None, now))

    for row in conn.execute("SELECT instance_id, env FROM ec2_instances"):
        check_resource(row[0], "ec2_instance", row[1])
    for row in conn.execute("SELECT vm_id, env FROM azure_vms"):
        check_resource(row[0], "azure_vm", row[1])
    for row in conn.execute("SELECT bucket_name, env FROM s3_buckets"):
        check_resource(row[0], "s3_bucket", row[1])

    conn.executemany("""
        INSERT INTO tag_compliance (resource_id,resource_type,env,compliant,missing_tags,checked_at)
        VALUES (?,?,?,?,?,?)
    """, rows)
    conn.commit()


def generate_rightsizing_recommendations(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    recs = []

    # EC2 rightsizing
    for row in conn.execute(
        "SELECT instance_id,instance_type,avg_cpu_pct,avg_mem_pct,monthly_cost_usd,env FROM ec2_instances"
    ):
        iid, itype, cpu, mem, cost, env = row
        action = "right-sized"
        rec_type = itype
        savings = 0.0
        it_list = EC2_INSTANCE_TYPES

        if cpu < 20 and mem < 40:
            # Downsize
            idx = next((i for i, t in enumerate(it_list) if t["type"] == itype), -1)
            if idx > 0:
                rec_type = it_list[idx - 1]["type"]
                rec_cost = it_list[idx - 1]["on_demand_hourly"] * 24 * 30
                savings = round(cost - rec_cost, 2)
                action = "downsize"
        elif cpu > 80 or mem > 85:
            idx = next((i for i, t in enumerate(it_list) if t["type"] == itype), -1)
            if idx < len(it_list) - 1:
                rec_type = it_list[idx + 1]["type"]
                action = "upsize"

        recs.append((iid, "ec2_instance", itype, rec_type, cost, max(savings, 0),
                     cpu, mem, action, env, now))

    # Azure VM rightsizing
    for row in conn.execute(
        "SELECT vm_id,vm_size,avg_cpu_pct,avg_mem_pct,monthly_cost_usd,env FROM azure_vms"
    ):
        vmid, vsize, cpu, mem, cost, env = row
        action = "right-sized"
        rec_size = vsize
        savings = 0.0
        vm_list = AZURE_VM_SIZES

        if cpu < 20 and mem < 40:
            idx = next((i for i, v in enumerate(vm_list) if v["size"] == vsize), -1)
            if idx > 0:
                rec_size = vm_list[idx - 1]["size"]
                rec_cost = vm_list[idx - 1]["hourly"] * 24 * 30
                savings = round(cost - rec_cost, 2)
                action = "downsize"
        elif cpu > 80 or mem > 85:
            idx = next((i for i, v in enumerate(vm_list) if v["size"] == vsize), -1)
            if idx < len(vm_list) - 1:
                rec_size = vm_list[idx + 1]["size"]
                action = "upsize"

        recs.append((vmid, "azure_vm", vsize, rec_size, cost, max(savings, 0),
                     cpu, mem, action, env, now))

    conn.executemany("""
        INSERT INTO rightsizing_recommendations
        (resource_id,resource_type,current_type,recommended_type,
         current_cost_monthly,estimated_savings_monthly,
         avg_cpu_pct,avg_mem_pct,action,env,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
    """, recs)
    conn.commit()


def provision_reserved_instances(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    expiry = (datetime.utcnow() + timedelta(days=365)).date().isoformat()
    ris = [
        ("aws-ri-001", "aws",   "m5.xlarge",        "eu-west-2", "1yr", "partial_upfront", 2, 98.0,  expiry),
        ("aws-ri-002", "aws",   "c5.large",          "eu-west-2", "1yr", "all_upfront",     2, 56.0,  expiry),
        ("aws-ri-003", "aws",   "m5.xlarge",         "eu-west-2", "3yr", "all_upfront",     1, 72.0,  expiry),
        ("aws-ri-004", "aws",   "r5.large",          "eu-west-2", "1yr", "partial_upfront", 1, 88.0,  expiry),
        ("az-ri-001",  "azure", "Standard_D4s_v3",   "uksouth",   "1yr", "all_upfront",     3, 148.0, expiry),
        ("az-ri-002",  "azure", "Standard_F4s_v2",   "uksouth",   "1yr", "partial_upfront", 1, 110.0, expiry),
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO reserved_instances
        (ri_id,cloud,instance_type,region,term,payment_option,quantity,monthly_cost_usd,expiry_date,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)
    """, [(r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],now) for r in ris])
    conn.commit()


def run_cis_compliance_checks(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    checks = []

    check_results = {
        "iam_root_access_key_absence":      ("pass",  "HIGH",   None,   "No root access key detected"),
        "iam_mfa_enabled_for_console_users":("pass",  "HIGH",   None,   "MFA enforced via IAM policy"),
        "iam_access_key_rotation_90_days":  ("fail",  "MEDIUM", "ak-user-svc-legacy", "Access key age: 142 days. Rotate immediately."),
        "s3_bucket_public_access_blocked":  ("fail",  "HIGH",   "app-assets-dev", "Public access not blocked on dev bucket"),
        "s3_bucket_encryption_enabled":     ("fail",  "MEDIUM", "app-assets-dev", "Encryption not enabled"),
        "vpc_flow_logs_enabled":            ("pass",  "MEDIUM", None,   "Flow logs active on all prod VPCs"),
        "vpc_default_sg_restricts_all":     ("pass",  "HIGH",   None,   "Default SG restricts all inbound/outbound"),
        "cloudtrail_enabled_all_regions":   ("pass",  "HIGH",   None,   "CloudTrail enabled in all regions"),
        "cloudwatch_log_group_retention":   ("fail",  "LOW",    "lg-dev-app", "Log retention not set — defaults to never expire"),
        "rds_encryption_at_rest":           ("pass",  "HIGH",   None,   "All RDS instances encrypted with KMS"),
        "rds_multi_az_enabled":             ("pass",  "MEDIUM", None,   "Prod RDS has Multi-AZ enabled"),
        "ec2_ebs_encryption_by_default":    ("pass",  "MEDIUM", None,   "EBS default encryption enabled"),
        "iam_password_policy_strong":       ("pass",  "MEDIUM", None,   "Min 14 chars, complexity, 90-day rotation"),
        "azure_nsg_restrict_rdp":           ("pass",  "HIGH",   None,   "RDP (3389) restricted to VPN CIDR only"),
        "azure_nsg_restrict_ssh":           ("pass",  "HIGH",   None,   "SSH (22) restricted to bastion subnet only"),
        "azure_storage_https_only":         ("pass",  "HIGH",   None,   "All storage accounts enforce HTTPS"),
        "azure_keyvault_purge_protection":  ("fail",  "MEDIUM", "kv-dev-secrets", "Purge protection not enabled on dev Key Vault"),
        "azure_monitor_diagnostic_settings":("pass",  "LOW",    None,   "Diagnostic settings configured for all subscriptions"),
    }

    remediations = {
        "fail": {
            "iam_access_key_rotation_90_days": "Run PowerShell: Invoke-IAMKeyRotation.ps1 -Username svc-legacy",
            "s3_bucket_public_access_blocked": "Enable S3 Block Public Access via AWS Console or Terraform",
            "s3_bucket_encryption_enabled":    "Apply S3 bucket encryption policy via Terraform",
            "cloudwatch_log_group_retention":  "Set retention policy: aws logs put-retention-policy",
            "azure_keyvault_purge_protection": "Enable via: az keyvault update --enable-purge-protection true",
        }
    }

    cloud_map = {
        "aws": ["iam_", "s3_", "vpc_", "cloudtrail", "cloudwatch", "rds_", "ec2_"],
        "azure": ["azure_"],
    }

    for check_id, (status, severity, resource_id, finding) in check_results.items():
        cloud = "aws"
        for az_prefix in cloud_map["azure"]:
            if check_id.startswith(az_prefix):
                cloud = "azure"
                break
        remediation = remediations.get("fail", {}).get(check_id) if status == "fail" else None
        checks.append((check_id, check_id.replace("_", " ").title(), cloud,
                        status, severity, resource_id, finding, remediation, now))

    conn.executemany("""
        INSERT INTO cis_compliance
        (check_id,check_name,cloud,status,severity,resource_id,finding,remediation,checked_at)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, checks)
    conn.commit()


def provision_iam_roles(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    roles = [
        # (role_id, name, cloud, env, has_boundary, last_used_days, admin, wildcard)
        ("iam-r-001", "DataPipelineRole",    "aws",   "prod",    True,  1,   False, False),
        ("iam-r-002", "EC2InstanceRole",     "aws",   "prod",    True,  0,   False, False),
        ("iam-r-003", "LambdaExecutionRole", "aws",   "prod",    True,  2,   False, False),
        ("iam-r-004", "DevOpsDeployRole",    "aws",   "staging", True,  5,   False, False),
        ("iam-r-005", "DevAdminRole",        "aws",   "dev",     False, 3,   True,  True),  # finding
        ("iam-r-006", "SvcLegacyRole",       "aws",   "prod",    False, 180, False, True),  # finding
        ("iam-r-007", "AzureContributorSP",  "azure", "prod",    True,  1,   False, False),
        ("iam-r-008", "AKSClusterIdentity",  "azure", "prod",    True,  0,   False, False),
        ("iam-r-009", "AzureDevSP",          "azure", "dev",     False, 7,   False, False),
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO iam_roles
        (role_id,role_name,cloud,env,permissions_boundary,last_used_days,admin_access,wildcard_actions,created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, [(r[0],r[1],r[2],r[3],1 if r[4] else 0,r[5],1 if r[6] else 0,1 if r[7] else 0,now)
          for r in roles])
    conn.commit()


def provision_iam_access_keys(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    keys = [
        # (key_id, username, env, age_days, last_used_days, active)
        ("AK001", "svc-data-pipeline", "prod",    45,  1,   True),
        ("AK002", "svc-deploy",        "staging", 60,  2,   True),
        ("AK003", "svc-legacy",        "prod",    142, 35,  True),   # compliance finding
        ("AK004", "dev-user-1",        "dev",     30,  0,   True),
        ("AK005", "old-service",       "prod",    200, 200, True),   # critical finding
        ("AK006", "ci-runner",         "staging", 88,  0,   True),   # near expiry
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO iam_access_keys
        (key_id,username,env,age_days,last_used_days,active,created_at)
        VALUES (?,?,?,?,?,?,?)
    """, [(k[0],k[1],k[2],k[3],k[4],1 if k[5] else 0,now) for k in keys])
    conn.commit()


def provision_metrics(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    metrics = []
    for row in conn.execute("SELECT instance_id, avg_cpu_pct, avg_mem_pct, env FROM ec2_instances"):
        iid, cpu, mem, env = row
        metrics.append((iid, "ec2_instance", "cpu_utilization_pct",    cpu,  "percent", env, now))
        metrics.append((iid, "ec2_instance", "memory_utilization_pct", mem,  "percent", env, now))
        metrics.append((iid, "ec2_instance", "disk_io_read_iops",      125.0,"iops",    env, now))
        metrics.append((iid, "ec2_instance", "network_in_bytes",       2048.0,"bytes",  env, now))
    for row in conn.execute("SELECT vm_id, avg_cpu_pct, avg_mem_pct, env FROM azure_vms"):
        vmid, cpu, mem, env = row
        metrics.append((vmid, "azure_vm", "cpu_utilization_pct",    cpu,  "percent", env, now))
        metrics.append((vmid, "azure_vm", "memory_utilization_pct", mem,  "percent", env, now))
    conn.executemany("""
        INSERT INTO metrics (resource_id,resource_type,metric_name,value,unit,env,timestamp)
        VALUES (?,?,?,?,?,?,?)
    """, metrics)
    conn.commit()


def provision_alerts(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    alerts = [
        # (alert_id, name, resource_id, rtype, metric, threshold, op, current, state, env, triggered_at)
        ("alrt-001", "High CPU — prod EC2",   "i-p0001abcd", "ec2_instance", "cpu_utilization_pct",    80.0, ">", 72.0, "ok",        "prod",    None),
        ("alrt-002", "High Mem — prod EC2",   "i-p0001abcd", "ec2_instance", "memory_utilization_pct", 85.0, ">", 78.0, "ok",        "prod",    None),
        ("alrt-003", "High CPU — prod EC2 2", "i-p0002abcd", "ec2_instance", "cpu_utilization_pct",    80.0, ">", 68.0, "ok",        "prod",    None),
        ("alrt-004", "CPU Spike — dev",       "i-d0001abcd", "ec2_instance", "cpu_utilization_pct",    80.0, ">", 85.0, "triggered", "dev",     now),
        ("alrt-005", "High Mem — Azure VM",   "vm-p0001",    "azure_vm",     "memory_utilization_pct", 85.0, ">", 70.0, "ok",        "prod",    None),
        ("alrt-006", "CPU Alert — Azure VM",  "vm-p0001",    "azure_vm",     "cpu_utilization_pct",    80.0, ">", 65.0, "ok",        "prod",    None),
        ("alrt-007", "Low CPU — oversized",   "i-p0006abcd", "ec2_instance", "cpu_utilization_pct",    5.0,  "<", 8.0,  "triggered", "prod",    now),
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO alerts
        (alert_id,alert_name,resource_id,resource_type,metric_name,threshold,operator,
         current_value,state,env,triggered_at,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    """, [(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],now) for a in alerts])
    conn.commit()


def provision_linux_servers(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    servers = [
        # (hostname, os, env, cpu, mem, disk, load, ports, last_patch, crons, services)
        ("web-01-prod", "RHEL 8.6",    "prod",    42.0, 68.0, 55.0, 1.2, "80,443,22",     14, 3, 12),
        ("web-02-prod", "RHEL 8.6",    "prod",    38.0, 71.0, 52.0, 1.0, "80,443,22",     14, 3, 12),
        ("api-01-prod", "Ubuntu 22.04","prod",    55.0, 74.0, 42.0, 1.8, "8080,443,22",   7,  5, 8),
        ("api-02-prod", "Ubuntu 22.04","prod",    48.0, 70.0, 40.0, 1.5, "8080,443,22",   7,  5, 8),
        ("db-01-prod",  "RHEL 8.6",    "prod",    35.0, 82.0, 78.0, 0.9, "5432,22",       21, 2, 6),
        ("web-01-stg",  "Ubuntu 22.04","staging", 30.0, 55.0, 35.0, 0.8, "80,443,22",     30, 2, 8),
        ("api-01-stg",  "Ubuntu 22.04","staging", 25.0, 48.0, 30.0, 0.6, "8080,443,22",   30, 3, 6),
        ("dev-01",      "Ubuntu 22.04","dev",      8.0, 30.0, 25.0, 0.3, "22,8080,3000",  60, 5, 4),
        ("dev-02",      "Ubuntu 22.04","dev",      5.0, 22.0, 20.0, 0.2, "22,8080",       60, 3, 3),
        ("bastion-01",  "RHEL 8.6",    "prod",    2.0,  18.0, 15.0, 0.1, "22",            7,  1, 3),
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO linux_servers
        (hostname,os,env,cpu_pct,mem_pct,disk_pct,load_avg,open_ports,
         last_patch_days,cron_jobs,services_running,checked_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    """, [(s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7],s[8],s[9],s[10],now) for s in servers])
    conn.commit()


def provision_cost_allocation(conn: sqlite3.Connection) -> None:
    now = datetime.utcnow().isoformat()
    period = datetime.utcnow().strftime("%Y-%m")
    entries = [
        ("prod",    "aws",   "ec2",     1250.0, 1400.0),
        ("prod",    "aws",   "s3",      410.0,  500.0),
        ("prod",    "aws",   "rds",     380.0,  400.0),
        ("prod",    "aws",   "lambda",  45.0,   100.0),
        ("prod",    "azure", "vms",     820.0,  900.0),
        ("prod",    "azure", "storage", 180.0,  200.0),
        ("prod",    "azure", "aks",     340.0,  350.0),
        ("staging", "aws",   "ec2",     280.0,  350.0),
        ("staging", "aws",   "s3",      22.0,   50.0),
        ("staging", "azure", "vms",     200.0,  250.0),
        ("dev",     "aws",   "ec2",     55.0,   150.0),
        ("dev",     "aws",   "s3",      8.0,    20.0),
        ("dev",     "azure", "vms",     75.0,   100.0),
    ]
    conn.executemany("""
        INSERT OR IGNORE INTO cost_allocation
        (env,cloud,service,monthly_cost_usd,budget_usd,period)
        VALUES (?,?,?,?,?,?)
    """, [(e[0],e[1],e[2],e[3],e[4],period) for e in entries])
    conn.commit()


# ── Bootstrap ─────────────────────────────────────────────────────────────────

def bootstrap_cloud_infra(conn: sqlite3.Connection) -> None:
    create_schema(conn)
    provision_ec2_instances(conn)
    provision_azure_vms(conn)
    provision_s3_buckets(conn)
    provision_resource_tags(conn)
    evaluate_tag_compliance(conn)
    generate_rightsizing_recommendations(conn)
    provision_reserved_instances(conn)
    run_cis_compliance_checks(conn)
    provision_iam_roles(conn)
    provision_iam_access_keys(conn)
    provision_metrics(conn)
    provision_alerts(conn)
    provision_linux_servers(conn)
    provision_cost_allocation(conn)


# ── Query helpers ─────────────────────────────────────────────────────────────

def query_cost_summary_by_env(conn: sqlite3.Connection) -> list:
    """Total monthly cost per environment across AWS + Azure."""
    return conn.execute("""
        SELECT env, SUM(monthly_cost_usd) as total_cost, SUM(budget_usd) as total_budget
        FROM cost_allocation
        GROUP BY env
        ORDER BY total_cost DESC
    """).fetchall()


def query_tag_compliance_summary(conn: sqlite3.Connection) -> list:
    """Tag compliance rate by resource type and environment."""
    return conn.execute("""
        SELECT resource_type, env,
               COUNT(*) as total,
               SUM(compliant) as compliant,
               ROUND(100.0 * SUM(compliant) / COUNT(*), 1) as compliance_pct
        FROM tag_compliance
        GROUP BY resource_type, env
        ORDER BY compliance_pct
    """).fetchall()


def query_rightsizing_savings(conn: sqlite3.Connection) -> list:
    """Top rightsizing opportunities by estimated savings."""
    return conn.execute("""
        SELECT resource_id, resource_type, current_type, recommended_type,
               avg_cpu_pct, avg_mem_pct, estimated_savings_monthly, action, env
        FROM rightsizing_recommendations
        WHERE action = 'downsize' AND estimated_savings_monthly > 0
        ORDER BY estimated_savings_monthly DESC
    """).fetchall()


def query_ri_coverage(conn: sqlite3.Connection) -> dict:
    """Reserved Instance coverage rates for AWS and Azure."""
    aws_total = conn.execute("SELECT COUNT(*) FROM ec2_instances").fetchone()[0]
    aws_covered = conn.execute("SELECT COUNT(*) FROM ec2_instances WHERE ri_covered=1").fetchone()[0]
    az_total = conn.execute("SELECT COUNT(*) FROM azure_vms").fetchone()[0]
    az_covered = conn.execute("SELECT COUNT(*) FROM azure_vms WHERE ri_covered=1").fetchone()[0]
    return {
        "aws_total": aws_total,
        "aws_ri_covered": aws_covered,
        "aws_coverage_pct": round(100 * aws_covered / aws_total, 1) if aws_total else 0,
        "azure_total": az_total,
        "azure_ri_covered": az_covered,
        "azure_coverage_pct": round(100 * az_covered / az_total, 1) if az_total else 0,
    }


def query_cis_findings(conn: sqlite3.Connection) -> list:
    """Failed CIS benchmark checks ordered by severity."""
    return conn.execute("""
        SELECT check_id, check_name, cloud, severity, resource_id, finding, remediation
        FROM cis_compliance
        WHERE status = 'fail'
        ORDER BY CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END
    """).fetchall()


def query_iam_security_findings(conn: sqlite3.Connection) -> list:
    """IAM roles with admin access or wildcard actions (high risk)."""
    findings = []
    for row in conn.execute("""
        SELECT role_id, role_name, cloud, env, admin_access, wildcard_actions,
               last_used_days, permissions_boundary
        FROM iam_roles
        WHERE admin_access=1 OR wildcard_actions=1 OR last_used_days > 90
    """):
        rid, rname, cloud, env, admin, wildcard, last_used, boundary = row
        issues = []
        if admin:
            issues.append("admin_access")
        if wildcard:
            issues.append("wildcard_actions")
        if last_used > 90:
            issues.append(f"unused_{last_used}d")
        findings.append({
            "role_id": rid, "role_name": rname, "cloud": cloud, "env": env,
            "issues": issues, "has_permissions_boundary": bool(boundary)
        })
    # Access keys over 90 days
    for row in conn.execute("""
        SELECT key_id, username, env, age_days, last_used_days
        FROM iam_access_keys
        WHERE age_days > 90
    """):
        kid, user, env, age, last_used = row
        findings.append({
            "key_id": kid, "username": user, "env": env,
            "issues": [f"key_age_{age}d"],
            "last_used_days": last_used
        })
    return findings


def query_active_alerts(conn: sqlite3.Connection) -> list:
    """Currently triggered alerts."""
    return conn.execute("""
        SELECT alert_id, alert_name, resource_id, resource_type,
               metric_name, threshold, current_value, env, triggered_at
        FROM alerts
        WHERE state = 'triggered'
        ORDER BY env, triggered_at
    """).fetchall()


def query_linux_server_health(conn: sqlite3.Connection) -> list:
    """Linux servers with high resource utilisation or stale patches."""
    return conn.execute("""
        SELECT hostname, os, env, cpu_pct, mem_pct, disk_pct, load_avg,
               last_patch_days, services_running
        FROM linux_servers
        ORDER BY env DESC, cpu_pct DESC
    """).fetchall()


def query_total_potential_savings(conn: sqlite3.Connection) -> float:
    """Total estimated monthly savings from all rightsizing recommendations."""
    result = conn.execute(
        "SELECT COALESCE(SUM(estimated_savings_monthly),0) FROM rightsizing_recommendations WHERE action='downsize'"
    ).fetchone()[0]
    return round(result, 2)


def get_governance_dashboard(conn: sqlite3.Connection) -> dict:
    """Full governance summary for operational reporting."""
    total_monthly = conn.execute(
        "SELECT COALESCE(SUM(monthly_cost_usd),0) FROM cost_allocation WHERE env='prod'"
    ).fetchone()[0]
    total_budget = conn.execute(
        "SELECT COALESCE(SUM(budget_usd),0) FROM cost_allocation WHERE env='prod'"
    ).fetchone()[0]
    cis_pass = conn.execute("SELECT COUNT(*) FROM cis_compliance WHERE status='pass'").fetchone()[0]
    cis_fail = conn.execute("SELECT COUNT(*) FROM cis_compliance WHERE status='fail'").fetchone()[0]
    tag_compliant = conn.execute("SELECT SUM(compliant) FROM tag_compliance").fetchone()[0] or 0
    tag_total = conn.execute("SELECT COUNT(*) FROM tag_compliance").fetchone()[0]
    alerts_triggered = conn.execute("SELECT COUNT(*) FROM alerts WHERE state='triggered'").fetchone()[0]
    savings = query_total_potential_savings(conn)
    ri = query_ri_coverage(conn)

    return {
        "prod_monthly_cost_usd": round(total_monthly, 2),
        "prod_budget_usd": round(total_budget, 2),
        "budget_utilisation_pct": round(100 * total_monthly / total_budget, 1) if total_budget else 0,
        "cis_pass": cis_pass,
        "cis_fail": cis_fail,
        "cis_compliance_pct": round(100 * cis_pass / (cis_pass + cis_fail), 1) if (cis_pass + cis_fail) else 0,
        "tag_compliance_pct": round(100 * tag_compliant / tag_total, 1) if tag_total else 0,
        "active_alerts": alerts_triggered,
        "total_rightsizing_savings_usd": savings,
        "aws_ri_coverage_pct": ri["aws_coverage_pct"],
        "azure_ri_coverage_pct": ri["azure_coverage_pct"],
    }
