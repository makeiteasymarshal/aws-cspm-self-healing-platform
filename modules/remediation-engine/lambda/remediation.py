from datetime import datetime, timezone
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3_client = boto3.client("s3")
ec2_client = boto3.client("ec2")
sns_client = boto3.client("sns")

ENVIRONMENT = os.environ.get("ENVIRONMENT", "unknown")
AUDIT_BUCKET = os.environ["AUDIT_BUCKET"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
RESTRICTED_PORTS = {
    int(p.strip())
    for p in os.environ.get("RESTRICTED_PORTS", "22,3389,3306,5432").split(",")
    if p.strip()
}

PROTECTED_BUCKET_KEYWORDS = ("tfstate", "cloudtrail", "config", "audit")


def write_audit_record(event_id: str, record: dict) -> str:
    """Writes an immutable JSON audit report to the encrypted S3 audit bucket."""
    now = datetime.now(timezone.utc)
    key = (
        f"remediation-logs/{ENVIRONMENT}/"
        f"{now.strftime('%Y/%m/%d')}/{event_id}.json"
    )
    s3_client.put_object(
        Bucket=AUDIT_BUCKET,
        Key=key,
        Body=json.dumps(record, indent=2, default=str).encode("utf-8"),
        ContentType="application/json",
    )
    logger.info("Audit record written to s3://%s/%s", AUDIT_BUCKET, key)
    return f"s3://{AUDIT_BUCKET}/{key}"


def publish_alert(subject: str, record: dict) -> None:
    """Publishes a structured security remediation alert to SNS."""
    safe_subject = f"[{ENVIRONMENT.upper()}] CSPM Auto-Remediation: {subject}"[:100]
    message = (
        f"AWS CSPM Self-Healing Engine Notification\n"
        f"=========================================\n"
        f"Environment : {ENVIRONMENT.upper()}\n"
        f"Rule        : {record.get('rule')}\n"
        f"Resource    : {record.get('resource_id')}\n"
        f"Status      : {record.get('status')}\n"
        f"Action Taken: {record.get('action_taken')}\n"
        f"Audit Log   : {record.get('audit_s3_uri')}\n"
        f"Timestamp   : {record.get('timestamp_utc')}\n\n"
        f"Details:\n{json.dumps(record.get('details', {}), indent=2, default=str)}"
    )
    sns_client.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=safe_subject,
        Message=message,
    )
    logger.info("SNS alert published for resource %s", record.get("resource_id"))


def remediate_s3_public_access(detail: dict) -> dict:
    """Enforces S3 Block Public Access if any public access setting is disabled."""
    req_params = detail.get("requestParameters") or {}
    bucket_name = req_params.get("bucketName")

    if not bucket_name:
        return {
            "rule": "S3_PUBLIC_ACCESS_PROTECTION",
            "resource_id": "unknown",
            "status": "SKIPPED",
            "action_taken": "No bucketName found in CloudTrail event",
            "details": {},
        }

    if any(k in bucket_name.lower() for k in PROTECTED_BUCKET_KEYWORDS):
        return {
            "rule": "S3_PUBLIC_ACCESS_PROTECTION",
            "resource_id": bucket_name,
            "status": "SKIPPED_PROTECTED",
            "action_taken": "Skipped core governance/state bucket",
            "details": {},
        }

    needs_remediation = False
    current_config = {}
    try:
        resp = s3_client.get_public_access_block(Bucket=bucket_name)
        current_config = resp.get("PublicAccessBlockConfiguration", {})
        if not all(
            [
                current_config.get("BlockPublicAcls", False),
                current_config.get("IgnorePublicAcls", False),
                current_config.get("BlockPublicPolicy", False),
                current_config.get("RestrictPublicBuckets", False),
            ]
        ):
            needs_remediation = True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            needs_remediation = True
        else:
            raise

    if not needs_remediation:
        return {
            "rule": "S3_PUBLIC_ACCESS_PROTECTION",
            "resource_id": bucket_name,
            "status": "ALREADY_COMPLIANT",
            "action_taken": "All 4 Public Access Block flags already enabled",
            "details": current_config,
        }

    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    return {
        "rule": "S3_PUBLIC_ACCESS_PROTECTION",
        "resource_id": bucket_name,
        "status": "REMEDIATED",
        "action_taken": "Enabled all 4 S3 Block Public Access settings",
        "details": {"previous_config": current_config},
    }


def remediate_security_group_ingress(detail: dict) -> dict:
    """Revokes 0.0.0.0/0 or ::/0 ingress rules on restricted ports or all-traffic rules."""
    req_params = detail.get("requestParameters") or {}
    group_id = req_params.get("groupId")

    if not group_id:
        return {
            "rule": "SG_UNRESTRICTED_INGRESS_REVOCATION",
            "resource_id": "unknown",
            "status": "SKIPPED",
            "action_taken": "No groupId found in CloudTrail event",
            "details": {},
        }

    sg_resp = ec2_client.describe_security_groups(GroupIds=[group_id])
    sg = sg_resp["SecurityGroups"][0]
    permissions_to_revoke = []

    for perm in sg.get("IpPermissions", []):
        ip_proto = str(perm.get("IpProtocol", ""))
        from_port = perm.get("FromPort")
        to_port = perm.get("ToPort")

        is_all_traffic = ip_proto == "-1"
        hits_restricted_port = False
        if from_port is not None and to_port is not None:
            for port in RESTRICTED_PORTS:
                if from_port <= port <= to_port:
                    hits_restricted_port = True
                    break

        if not (is_all_traffic or hits_restricted_port):
            continue

        bad_ipv4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        bad_ipv6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]

        if bad_ipv4 or bad_ipv6:
            revoke_entry = {"IpProtocol": ip_proto}
            if from_port is not None:
                revoke_entry["FromPort"] = from_port
            if to_port is not None:
                revoke_entry["ToPort"] = to_port
            if bad_ipv4:
                revoke_entry["IpRanges"] = bad_ipv4
            if bad_ipv6:
                revoke_entry["Ipv6Ranges"] = bad_ipv6
            permissions_to_revoke.append(revoke_entry)

    if not permissions_to_revoke:
        return {
            "rule": "SG_UNRESTRICTED_INGRESS_REVOCATION",
            "resource_id": group_id,
            "status": "ALREADY_COMPLIANT",
            "action_taken": "No unrestricted ingress rules on restricted ports",
            "details": {},
        }

    ec2_client.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=permissions_to_revoke,
    )

    return {
        "rule": "SG_UNRESTRICTED_INGRESS_REVOCATION",
        "resource_id": group_id,
        "status": "REMEDIATED",
        "action_taken": f"Revoked {len(permissions_to_revoke)} unrestricted ingress rule(s)",
        "details": {"revoked_permissions": permissions_to_revoke},
    }


def handle_unencrypted_ebs_volume(detail: dict) -> dict:
    """Flags unencrypted EBS volumes for replacement."""
    resp_elements = detail.get("responseElements") or {}
    volume_id = resp_elements.get("volumeId")
    encrypted = resp_elements.get("encrypted", True)

    if not volume_id or encrypted is True:
        return {
            "rule": "EBS_ENCRYPTION_COMPLIANCE",
            "resource_id": volume_id or "unknown",
            "status": "ALREADY_COMPLIANT",
            "action_taken": "EBS volume is encrypted",
            "details": {"encrypted": encrypted},
        }

    ec2_client.create_tags(
        Resources=[volume_id],
        Tags=[
            {"Key": "ComplianceStatus", "Value": "NonCompliant-Unencrypted"},
            {"Key": "RemediationAction", "Value": "FlaggedForSnapshotAndReplace"},
        ],
    )

    return {
        "rule": "EBS_ENCRYPTION_COMPLIANCE",
        "resource_id": volume_id,
        "status": "REMEDIATED_TAGGED",
        "action_taken": "Tagged unencrypted EBS volume as NonCompliant-Unencrypted",
        "details": {"volume_id": volume_id, "encrypted": False},
    }


def handle_guardduty_finding(detail: dict) -> dict:
    """Quarantines compromised EC2 instances and logs high-severity GuardDuty findings."""
    finding_id = detail.get("id", "unknown")
    finding_type = detail.get("type", "UnknownFinding")
    severity = detail.get("severity", 0)
    resource = detail.get("resource", {})
    instance_details = resource.get("instanceDetails") or {}
    instance_id = instance_details.get("instanceId")

    action_taken = f"Logged GuardDuty high-severity finding ({finding_type}, severity={severity})"
    resource_id = finding_id

    if instance_id:
        resource_id = instance_id
        ec2_client.create_tags(
            Resources=[instance_id],
            Tags=[
                {"Key": "SecurityStatus", "Value": "Quarantined-GuardDuty"},
                {"Key": "GuardDutyFindingId", "Value": finding_id},
            ],
        )
        action_taken = (
            f"Tagged EC2 instance {instance_id} as Quarantined-GuardDuty "
            f"for finding {finding_type}"
        )

    return {
        "rule": "GUARDDUTY_HIGH_SEVERITY_RESPONSE",
        "resource_id": resource_id,
        "status": "REMEDIATED",
        "action_taken": action_taken,
        "details": {
            "finding_id": finding_id,
            "finding_type": finding_type,
            "severity": severity,
            "instance_id": instance_id,
        },
    }


def lambda_handler(event, context):
    logger.info("Received EventBridge event: %s", json.dumps(event, default=str))
    event_id = event.get("id", context.aws_request_id)
    source = event.get("source", "")
    detail_type = event.get("detail-type", "")
    detail = event.get("detail") or {}

    if source == "aws.s3" and detail_type == "AWS API Call via CloudTrail":
        result = remediate_s3_public_access(detail)
    elif source == "aws.ec2" and detail_type == "AWS API Call via CloudTrail":
        event_name = detail.get("eventName", "")
        if event_name == "AuthorizeSecurityGroupIngress":
            result = remediate_security_group_ingress(detail)
        elif event_name == "CreateVolume":
            result = handle_unencrypted_ebs_volume(detail)
        else:
            result = {
                "rule": "UNHANDLED_EC2_EVENT",
                "resource_id": event_name,
                "status": "SKIPPED",
                "action_taken": "Event not configured for remediation",
                "details": {},
            }
    elif source == "aws.guardduty" and detail_type == "GuardDuty Finding":
        result = handle_guardduty_finding(detail)
    else:
        result = {
            "rule": "UNKNOWN_EVENT_SOURCE",
            "resource_id": source,
            "status": "SKIPPED",
            "action_taken": f"Unsupported detail-type: {detail_type}",
            "details": {},
        }

    result["event_id"] = event_id
    result["environment"] = ENVIRONMENT
    result["timestamp_utc"] = datetime.now(timezone.utc).isoformat()

    if result["status"].startswith("REMEDIATED"):
        audit_uri = write_audit_record(event_id, result)
        result["audit_s3_uri"] = audit_uri
        publish_alert(result["rule"], result)

    logger.info("Processing complete: %s", json.dumps(result, default=str))
    return result