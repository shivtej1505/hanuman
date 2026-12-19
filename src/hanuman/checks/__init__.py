from hanuman.checks import ec2, iam, monitoring, rds, s3

ALL_CHECKS = iam.CHECKS + s3.CHECKS + ec2.CHECKS + rds.CHECKS + monitoring.CHECKS
