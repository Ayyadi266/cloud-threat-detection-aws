"""Disable an AWS IAM access key as the containment step of playbook 01.

Default is a dry run: it prints what it would do and changes nothing.
Pass --execute to disable the key. The key is disabled, never deleted,
so the evidence stays available for the investigation.

Usage:
    python contain_access_key.py --user lab-dev-user --key-id AKIA... --execute

Requirements: pip install boto3 (credentials from the environment, never hard-coded).
"""

import argparse
import sys

import boto3
from botocore.exceptions import ClientError


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Disable a compromised IAM access key.")
    parser.add_argument("--user", required=True, help="IAM user that owns the key")
    parser.add_argument("--key-id", required=True, help="Access key ID to disable")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually disable the key. Without this flag the script only reports.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    iam = boto3.client("iam")

    try:
        keys = iam.list_access_keys(UserName=args.user)["AccessKeyMetadata"]
    except ClientError as err:
        print(f"ERROR: cannot list keys for {args.user}: {err}", file=sys.stderr)
        return 1

    match = [k for k in keys if k["AccessKeyId"] == args.key_id]
    if not match:
        print(f"ERROR: key {args.key_id} not found on user {args.user}", file=sys.stderr)
        return 1

    current_status = match[0]["Status"]
    print(f"Key {args.key_id} on {args.user} is currently {current_status}.")

    if current_status == "Inactive":
        print("Nothing to do: key is already inactive.")
        return 0

    if not args.execute:
        print("DRY RUN: would set status to Inactive. Re-run with --execute to apply.")
        return 0

    iam.update_access_key(UserName=args.user, AccessKeyId=args.key_id, Status="Inactive")
    print(f"Key {args.key_id} set to Inactive. Evidence kept; delete it after the investigation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
