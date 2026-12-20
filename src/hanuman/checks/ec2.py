import json

from botocore.exceptions import ClientError

from hanuman.checks.base import Check, Finding, error_code, parse_time, tag_dict

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
# Display names only; which ports are checked comes from the policy (default.toml).
PORT_NAMES = {
    22: "SSH",
    3389: "RDP",
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def security_groups(ctx):
    """All security groups in the region, fetched once per run (shared by two checks)."""
    if "security_groups" not in ctx.cache:
        groups = []
        for page in ctx.client("ec2").get_paginator("describe_security_groups").paginate():
            groups += page["SecurityGroups"]
        ctx.cache["security_groups"] = groups
    return ctx.cache["security_groups"]


def _open_ranges(rule):
    """Copy of an ingress rule keeping only its 0.0.0.0/0 and ::/0 ranges (None if it has neither)."""
    v4 = [{"CidrIp": r["CidrIp"]} for r in rule.get("IpRanges", []) if r.get("CidrIp") in OPEN_CIDRS]
    v6 = [{"CidrIpv6": r["CidrIpv6"]} for r in rule.get("Ipv6Ranges", []) if r.get("CidrIpv6") in OPEN_CIDRS]
    if not (v4 or v6):
        return None
    perm = {"IpProtocol": rule["IpProtocol"]}
    if "FromPort" in rule:
        perm.update(FromPort=rule["FromPort"], ToPort=rule["ToPort"])
    if v4:
        perm["IpRanges"] = v4
    if v6:
        perm["Ipv6Ranges"] = v6
    return perm


def _all_ports(rule):
    protocol = str(rule.get("IpProtocol"))
    if protocol == "-1":
        return "all traffic"
    if protocol in ("tcp", "6") and rule.get("FromPort", 1) <= 0 and rule.get("ToPort", 0) >= 65535:
        return "all TCP ports"
    return None


def _ports_hit(rule, ports):
    if str(rule.get("IpProtocol")) not in ("tcp", "6") or rule.get("FromPort") is None:
        return []
    low, high = rule["FromPort"], rule["ToPort"]
    return [
        f"port {port} ({PORT_NAMES[port]})" if port in PORT_NAMES else f"port {port}"
        for port in sorted(ports)
        if low <= port <= high
    ]


def _open_group_findings(ctx, ports, include_all_ports):
    findings = []
    groups = [g for g in security_groups(ctx) if ctx.in_scope(g["GroupId"], g.get("GroupName"), tags=g.get("Tags"))]
    for group in groups:
        for rule in group.get("IpPermissions", []):
            perm = _open_ranges(rule)
            if not perm:
                continue
            everything = _all_ports(rule)
            if everything and not include_all_ports:
                continue  # reported by the SSH/RDP/all-ports check
            exposure = everything or ", ".join(_ports_hit(rule, ports))
            if not exposure:
                continue
            cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])] + [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
            findings.append(
                Finding(
                    f"{group['GroupId']} ({group.get('GroupName', '')})",
                    f"{exposure} open to {', '.join(cidrs)}.",
                    f"aws ec2 revoke-security-group-ingress --region {ctx.region} --group-id {group['GroupId']} "
                    f"--ip-permissions '{json.dumps([perm], separators=(',', ':'))}'",
                    id=group["GroupId"],
                    tags=tag_dict(group.get("Tags")),
                )
            )
    return findings, len(groups)


def probe_security_groups(ctx):
    ctx.client("ec2").describe_security_groups(MaxResults=5)


def run_open_admin_ports(ctx, settings):
    return _open_group_findings(ctx, settings["ports"], include_all_ports=True)


def run_open_db_ports(ctx, settings):
    return _open_group_findings(ctx, settings["ports"], include_all_ports=False)


def probe_snapshots(ctx):
    ctx.client("ec2").describe_snapshots(OwnerIds=["self"], MaxResults=5)


def run_public_snapshots(ctx, settings):
    ec2 = ctx.client("ec2")
    findings, scanned = [], 0
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for snap in page["Snapshots"]:
            snap_id = snap["SnapshotId"]
            if not ctx.in_scope(snap_id, tags=snap.get("Tags")):
                continue
            scanned += 1
            try:
                perms = ec2.describe_snapshot_attribute(SnapshotId=snap_id, Attribute="createVolumePermission")
            except ClientError as err:
                ctx.warn(f"EBS snapshot {snap_id}: could not read permissions ({error_code(err) or err}).")
                continue
            if any(p.get("Group") == "all" for p in perms.get("CreateVolumePermissions", [])):
                findings.append(
                    Finding(
                        snap_id,
                        "Snapshot can be copied by any AWS account.",
                        f"aws ec2 modify-snapshot-attribute --region {ctx.region} --snapshot-id {snap_id} "
                        "--attribute createVolumePermission --operation-type remove --group-names all",
                        created=snap.get("StartTime"),
                        tags=tag_dict(snap.get("Tags")),
                    )
                )
    return findings, scanned


def probe_images(ctx):
    ctx.client("ec2").describe_images(Owners=["self"], MaxResults=5)


def run_public_amis(ctx, settings):
    images = [
        img
        for img in ctx.client("ec2").describe_images(Owners=["self"]).get("Images", [])
        if ctx.in_scope(img["ImageId"], img.get("Name"), tags=img.get("Tags"))
    ]
    findings = [
        Finding(
            f"{img['ImageId']} ({img.get('Name', '')})",
            "AMI can be launched by any AWS account.",
            f"aws ec2 modify-image-attribute --region {ctx.region} --image-id {img['ImageId']} "
            '--launch-permission "Remove=[{Group=all}]"',
            id=img["ImageId"],
            created=parse_time(img.get("CreationDate")),
            tags=tag_dict(img.get("Tags")),
        )
        for img in images
        if img.get("Public")
    ]
    return findings, len(images)


def probe_instances(ctx):
    ctx.client("ec2").describe_instances(MaxResults=5)


def run_imdsv1(ctx, settings):
    findings, scanned = [], 0
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate():
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                if inst.get("State", {}).get("Name") in ("terminated", "shutting-down"):
                    continue
                if not ctx.in_scope(inst["InstanceId"], tags=inst.get("Tags")):
                    continue
                scanned += 1
                meta = inst.get("MetadataOptions", {})
                if meta.get("HttpEndpoint") == "disabled" or meta.get("HttpTokens") == "required":
                    continue
                name = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), "")
                inst_id = inst["InstanceId"]
                findings.append(
                    Finding(
                        f"{inst_id} ({name})" if name else inst_id,
                        "Instance metadata service accepts IMDSv1 (no token required).",
                        f"aws ec2 modify-instance-metadata-options --region {ctx.region} --instance-id {inst_id} "
                        "--http-tokens required --http-endpoint enabled",
                        id=inst_id,
                        created=inst.get("LaunchTime"),
                        tags=tag_dict(inst.get("Tags")),
                    )
                )
    return findings, scanned


SG_FIX = (
    "Remove the 0.0.0.0/0 (and ::/0) rule. Restrict to known IPs, or reach the instance through "
    "SSM Session Manager or a VPN."
)

CHECKS = [
    Check(
        id="ec2-open-security-groups",
        title="Security group open to the internet on SSH, RDP or all ports",
        service="EC2",
        permission="ec2:DescribeSecurityGroups",
        fix=SG_FIX,
        fix_cmd="aws ec2 revoke-security-group-ingress --region {region} --group-id <sg-id> "
        "--protocol tcp --port 22 --cidr 0.0.0.0/0",
        unit="security group",
        probe=probe_security_groups,
        run=run_open_admin_ports,
    ),
    Check(
        id="ec2-open-db-ports",
        title="Security group open to the internet on database ports",
        service="EC2",
        permission="ec2:DescribeSecurityGroups",
        fix="Databases should never be reachable from the internet. Remove the 0.0.0.0/0 (and ::/0) rule and "
        "allow only the security groups of the apps that need the database.",
        fix_cmd="aws ec2 revoke-security-group-ingress --region {region} --group-id <sg-id> "
        "--protocol tcp --port 5432 --cidr 0.0.0.0/0",
        unit="security group",
        probe=probe_security_groups,
        run=run_open_db_ports,
    ),
    Check(
        id="ec2-public-ebs-snapshots",
        title="Public EBS snapshots",
        service="EC2",
        permission="ec2:DescribeSnapshots, ec2:DescribeSnapshotAttribute",
        fix="Remove public access from the snapshot. Share with specific account ids if needed.",
        fix_cmd="aws ec2 modify-snapshot-attribute --region {region} --snapshot-id <snapshot-id> "
        "--attribute createVolumePermission --operation-type remove --group-names all",
        unit="snapshot",
        probe=probe_snapshots,
        run=run_public_snapshots,
    ),
    Check(
        id="ec2-public-amis",
        title="Public AMIs",
        service="EC2",
        permission="ec2:DescribeImages",
        fix="Make the AMI private. Share with specific account ids if needed.",
        fix_cmd="aws ec2 modify-image-attribute --region {region} --image-id <ami-id> "
        '--launch-permission "Remove=[{{Group=all}}]"',
        unit="AMI",
        probe=probe_images,
        run=run_public_amis,
    ),
    Check(
        id="ec2-imdsv2",
        title="EC2 instance doesn't require IMDSv2",
        service="EC2",
        permission="ec2:DescribeInstances",
        fix="Require IMDSv2 (session tokens) so a vulnerable app can't be tricked into leaking the instance's "
        "role credentials (SSRF). Test first: very old SDKs and agents only support IMDSv1.",
        fix_cmd="aws ec2 modify-instance-metadata-options --region {region} --instance-id <instance-id> "
        "--http-tokens required --http-endpoint enabled",
        unit="instance",
        probe=probe_instances,
        run=run_imdsv1,
    ),
]
