from conftest import settings_for
from hanuman.checks import ec2


def add_rule(client, group_id, protocol, low, high, cidr="0.0.0.0/0"):
    perm = {"IpProtocol": protocol}
    if low is not None:
        perm.update(FromPort=low, ToPort=high)
    if ":" in cidr:
        perm["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
    else:
        perm["IpRanges"] = [{"CidrIp": cidr}]
    client.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[perm])


def test_open_security_groups(ctx):
    client = ctx.client("ec2")
    groups = {}
    for name in ("ssh", "https", "all", "rdp-v6", "ssh-office", "range"):
        groups[name] = client.create_security_group(GroupName=name, Description=name)["GroupId"]
    add_rule(client, groups["ssh"], "tcp", 22, 22)
    add_rule(client, groups["https"], "tcp", 443, 443)
    add_rule(client, groups["all"], "-1", None, None)
    add_rule(client, groups["rdp-v6"], "tcp", 3389, 3389, cidr="::/0")
    add_rule(client, groups["ssh-office"], "tcp", 22, 22, cidr="203.0.113.0/24")
    add_rule(client, groups["range"], "tcp", 0, 65535)

    ec2.probe_security_groups(ctx)
    found = {f.resource.split(" ")[1].strip("()"): f.detail for f in ec2.run_open_admin_ports(ctx, settings_for(ec2.run_open_admin_ports))[0]}
    assert sorted(found) == ["all", "range", "rdp-v6", "ssh"]
    assert "port 22" in found["ssh"]
    assert "all TCP ports" in found["range"]


def test_public_snapshots(ctx):
    client = ctx.client("ec2")
    vol = client.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    public = client.create_snapshot(VolumeId=vol)["SnapshotId"]
    client.create_snapshot(VolumeId=vol)
    client.modify_snapshot_attribute(
        SnapshotId=public, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )
    ec2.probe_snapshots(ctx)
    assert [f.resource for f in ec2.run_public_snapshots(ctx, settings_for(ec2.run_public_snapshots))[0]] == [public]


def test_public_amis(ctx):
    client = ctx.client("ec2")
    base_ami = client.describe_images()["Images"][0]["ImageId"]
    instance = client.run_instances(ImageId=base_ami, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    public = client.create_image(InstanceId=instance, Name="public-ami")["ImageId"]
    client.create_image(InstanceId=instance, Name="private-ami")
    client.modify_image_attribute(ImageId=public, LaunchPermission={"Add": [{"Group": "all"}]})
    ec2.probe_images(ctx)
    assert [f.resource for f in ec2.run_public_amis(ctx, settings_for(ec2.run_public_amis))[0]] == [f"{public} (public-ami)"]


def test_open_db_ports(ctx):
    client = ctx.client("ec2")
    groups = {}
    for name in ("postgres", "redis-office", "all", "web"):
        groups[name] = client.create_security_group(GroupName=name, Description=name)["GroupId"]
    add_rule(client, groups["postgres"], "tcp", 5432, 5432)
    add_rule(client, groups["redis-office"], "tcp", 6379, 6379, cidr="203.0.113.0/24")
    add_rule(client, groups["all"], "-1", None, None)  # reported by the SSH/RDP/all-ports check instead
    add_rule(client, groups["web"], "tcp", 443, 443)

    findings, _ = ec2.run_open_db_ports(ctx, settings_for(ec2.run_open_db_ports))
    assert [f.resource.split(" ")[0] for f in findings] == [groups["postgres"]]
    assert "PostgreSQL" in findings[0].detail
    assert f"--group-id {groups['postgres']}" in findings[0].fix_cmd
    assert '"FromPort":5432' in findings[0].fix_cmd and '"CidrIp":"0.0.0.0/0"' in findings[0].fix_cmd


def test_imdsv1(ctx):
    client = ctx.client("ec2")
    ami = client.describe_images()["Images"][0]["ImageId"]
    v1 = client.run_instances(ImageId=ami, MinCount=1, MaxCount=1,
                              MetadataOptions={"HttpTokens": "optional"})["Instances"][0]["InstanceId"]
    client.run_instances(ImageId=ami, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": "required"})
    ec2.probe_instances(ctx)
    findings, scanned = ec2.run_imdsv1(ctx, settings_for(ec2.run_imdsv1))
    assert [f.resource for f in findings] == [v1] and scanned == 2
    assert f"--instance-id {v1} --http-tokens required" in findings[0].fix_cmd


def test_findings_carry_tags_and_dates(ctx):
    client = ctx.client("ec2")
    group = client.create_security_group(
        GroupName="tagged", Description="t",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "owner", "Value": "alice"}]}],
    )["GroupId"]
    add_rule(client, group, "tcp", 22, 22)
    [finding] = ec2.run_open_admin_ports(ctx, settings_for(ec2.run_open_admin_ports))[0]
    assert finding.tags == {"owner": "alice"} and finding.created is None  # SGs have no creation date

    ami = client.describe_images()["Images"][0]["ImageId"]
    client.run_instances(ImageId=ami, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": "optional"},
                         TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "team", "Value": "api"}]}])
    [inst] = ec2.run_imdsv1(ctx, settings_for(ec2.run_imdsv1))[0]
    assert inst.tags == {"team": "api"} and inst.created is not None
