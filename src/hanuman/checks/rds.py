from botocore.exceptions import ClientError

from hanuman.checks.base import Check, Finding, error_code, tag_dict


def db_instances(ctx):
    """All DB instances in the region, fetched once per run (shared by two checks)."""
    if "db_instances" not in ctx.cache:
        instances = []
        for page in ctx.client("rds").get_paginator("describe_db_instances").paginate():
            instances += page["DBInstances"]
        ctx.cache["db_instances"] = instances
    return ctx.cache["db_instances"]


def _in_scope_instances(ctx):
    return [db for db in db_instances(ctx) if ctx.in_scope(db["DBInstanceIdentifier"], tags=db.get("TagList"))]


def probe_instances(ctx):
    ctx.client("rds").describe_db_instances(MaxRecords=20)


def run_public_instances(ctx, settings):
    instances = _in_scope_instances(ctx)
    findings = [
        Finding(
            db["DBInstanceIdentifier"],
            f"{db.get('Engine', 'DB')} instance is publicly accessible.",
            f"aws rds modify-db-instance --region {ctx.region} --db-instance-identifier {db['DBInstanceIdentifier']} "
            "--no-publicly-accessible --apply-immediately",
            created=db.get("InstanceCreateTime"),
            tags=tag_dict(db.get("TagList")),
        )
        for db in instances
        if db.get("PubliclyAccessible")
    ]
    return findings, len(instances)


def run_unencrypted_instances(ctx, settings):
    instances = _in_scope_instances(ctx)
    findings = []
    for db in instances:
        if db.get("StorageEncrypted"):
            continue
        db_id = db["DBInstanceIdentifier"]
        findings.append(
            Finding(
                db_id,
                f"{db.get('Engine', 'DB')} instance storage is not encrypted.",
                f"aws rds create-db-snapshot --region {ctx.region} --db-instance-identifier {db_id} "
                f"--db-snapshot-identifier {db_id}-plain\n"
                f"aws rds copy-db-snapshot --region {ctx.region} --source-db-snapshot-identifier {db_id}-plain "
                f"--target-db-snapshot-identifier {db_id}-encrypted --kms-key-id alias/aws/rds\n"
                f"aws rds restore-db-instance-from-db-snapshot --region {ctx.region} "
                f"--db-instance-identifier {db_id}-new --db-snapshot-identifier {db_id}-encrypted",
                created=db.get("InstanceCreateTime"),
                tags=tag_dict(db.get("TagList")),
            )
        )
    return findings, len(instances)


def probe_snapshots(ctx):
    ctx.client("rds").describe_db_snapshots(SnapshotType="manual", MaxRecords=20)


def _is_public(attributes):
    return any(a["AttributeName"] == "restore" and "all" in a.get("AttributeValues", []) for a in attributes)


def run_public_snapshots(ctx, settings):
    rds = ctx.client("rds")
    findings, scanned = [], 0
    for page in rds.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual"):
        for snap in page["DBSnapshots"]:
            snap_id = snap["DBSnapshotIdentifier"]
            if not ctx.in_scope(snap_id, tags=snap.get("TagList")):
                continue
            scanned += 1
            try:
                attrs = rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=snap_id)
            except ClientError as err:
                ctx.warn(f"RDS snapshot {snap_id}: could not read attributes ({error_code(err) or err}).")
                continue
            if _is_public(attrs["DBSnapshotAttributesResult"].get("DBSnapshotAttributes", [])):
                findings.append(
                    Finding(
                        snap_id,
                        "DB snapshot can be restored by any AWS account.",
                        f"aws rds modify-db-snapshot-attribute --region {ctx.region} --db-snapshot-identifier {snap_id} "
                        "--attribute-name restore --values-to-remove all",
                        created=snap.get("SnapshotCreateTime"),
                        tags=tag_dict(snap.get("TagList")),
                    )
                )
    try:
        pages = list(rds.get_paginator("describe_db_cluster_snapshots").paginate(SnapshotType="manual"))
    except ClientError as err:
        ctx.warn(f"RDS cluster snapshots: could not list ({error_code(err) or err}).")
        pages = []
    for page in pages:
        for snap in page["DBClusterSnapshots"]:
            snap_id = snap["DBClusterSnapshotIdentifier"]
            if not ctx.in_scope(snap_id, tags=snap.get("TagList")):
                continue
            scanned += 1
            try:
                attrs = rds.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=snap_id)
            except ClientError as err:
                ctx.warn(f"RDS cluster snapshot {snap_id}: could not read attributes ({error_code(err) or err}).")
                continue
            result = attrs["DBClusterSnapshotAttributesResult"].get("DBClusterSnapshotAttributes", [])
            if _is_public(result):
                findings.append(
                    Finding(
                        snap_id,
                        "DB cluster snapshot can be restored by any AWS account.",
                        f"aws rds modify-db-cluster-snapshot-attribute --region {ctx.region} "
                        f"--db-cluster-snapshot-identifier {snap_id} --attribute-name restore --values-to-remove all",
                        created=snap.get("SnapshotCreateTime"),
                        tags=tag_dict(snap.get("TagList")),
                    )
                )
    return findings, scanned


CHECKS = [
    Check(
        id="rds-public-instances",
        title="RDS instance publicly accessible",
        service="RDS",
        permission="rds:DescribeDBInstances",
        fix="Turn off public accessibility and reach the database from inside the VPC (bastion, SSM or VPN).",
        fix_cmd="aws rds modify-db-instance --region {region} --db-instance-identifier <db-id> "
        "--no-publicly-accessible --apply-immediately",
        unit="DB instance",
        probe=probe_instances,
        run=run_public_instances,
    ),
    Check(
        id="rds-unencrypted-storage",
        title="RDS storage not encrypted",
        service="RDS",
        permission="rds:DescribeDBInstances",
        fix="Encryption can't be turned on for an existing instance. Snapshot it, copy the snapshot with "
        "encryption, restore a new instance from the copy, then switch your app over and delete the old one.",
        fix_cmd="aws rds create-db-snapshot --region {region} --db-instance-identifier <db-id> "
        "--db-snapshot-identifier <db-id>-plain\n"
        "aws rds copy-db-snapshot --region {region} --source-db-snapshot-identifier <db-id>-plain "
        "--target-db-snapshot-identifier <db-id>-encrypted --kms-key-id alias/aws/rds\n"
        "aws rds restore-db-instance-from-db-snapshot --region {region} --db-instance-identifier <db-id>-new "
        "--db-snapshot-identifier <db-id>-encrypted",
        unit="DB instance",
        probe=probe_instances,
        run=run_unencrypted_instances,
    ),
    Check(
        id="rds-public-snapshots",
        title="Public RDS snapshots",
        service="RDS",
        permission="rds:DescribeDBSnapshots, rds:DescribeDBSnapshotAttributes, rds:DescribeDBClusterSnapshots, "
        "rds:DescribeDBClusterSnapshotAttributes",
        fix="Remove public restore access from the snapshot. Share with specific account ids if needed.",
        fix_cmd="aws rds modify-db-snapshot-attribute --region {region} --db-snapshot-identifier <snapshot-id> "
        "--attribute-name restore --values-to-remove all\n"
        "# cluster snapshots:\naws rds modify-db-cluster-snapshot-attribute --region {region} "
        "--db-cluster-snapshot-identifier <snapshot-id> --attribute-name restore --values-to-remove all",
        unit="snapshot",
        probe=probe_snapshots,
        run=run_public_snapshots,
    ),
]
