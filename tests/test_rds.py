from conftest import settings_for
from hanuman.checks import rds


def create_db(client, name, public):
    client.create_db_instance(
        DBInstanceIdentifier=name, DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="admin", MasterUserPassword="password123", AllocatedStorage=20,
        PubliclyAccessible=public,
    )


def test_public_instances(ctx):
    client = ctx.client("rds")
    create_db(client, "public-db", True)
    create_db(client, "private-db", False)
    rds.probe_instances(ctx)
    assert [f.resource for f in rds.run_public_instances(ctx, settings_for(rds.run_public_instances))[0]] == ["public-db"]


def test_public_snapshots(ctx):
    client = ctx.client("rds")
    create_db(client, "db", False)
    client.create_db_snapshot(DBInstanceIdentifier="db", DBSnapshotIdentifier="public-snap")
    client.create_db_snapshot(DBInstanceIdentifier="db", DBSnapshotIdentifier="private-snap")
    client.modify_db_snapshot_attribute(
        DBSnapshotIdentifier="public-snap", AttributeName="restore", ValuesToAdd=["all"]
    )
    rds.probe_snapshots(ctx)
    assert [f.resource for f in rds.run_public_snapshots(ctx, settings_for(rds.run_public_snapshots))[0]] == ["public-snap"]


def test_unencrypted_storage(ctx):
    client = ctx.client("rds")
    create_db(client, "plain-db", False)
    client.create_db_instance(
        DBInstanceIdentifier="secure-db", DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="admin", MasterUserPassword="password123", AllocatedStorage=20, StorageEncrypted=True,
    )
    findings, scanned = rds.run_unencrypted_instances(ctx, settings_for(rds.run_unencrypted_instances))
    assert [f.resource for f in findings] == ["plain-db"] and scanned == 2
    assert "--db-instance-identifier plain-db" in findings[0].fix_cmd


def test_rds_tags_and_created(ctx):
    client = ctx.client("rds")
    client.create_db_instance(
        DBInstanceIdentifier="tagged-db", DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="admin", MasterUserPassword="password123", AllocatedStorage=20,
        PubliclyAccessible=True, Tags=[{"Key": "team", "Value": "orders"}],
    )
    [finding] = rds.run_public_instances(ctx, settings_for(rds.run_public_instances))[0]
    assert finding.tags == {"team": "orders"} and finding.created is not None
