import hmac
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


B12_SUBMISSION_URL = "https://b12.io/apply/submission"


def iso8601_timestamp() -> str:
    """Return current UTC time as ISO 8601 with milliseconds and Z suffix."""
    now = datetime.now(timezone.utc)
    # e.g. 2026-01-06T16:59:37.571Z
    return now.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def getenv_required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        print(f"Missing required environment variable: {name}", file=sys.stderr)
        sys.exit(1)
    return value


def build_payload() -> dict:
    """
    Build the JSON payload.

    Values are provided via environment variables so this script can be reused
    across different CI systems.
    """
    timestamp = iso8601_timestamp()

    payload = {
        "action_run_link": getenv_required("B12_ACTION_RUN_LINK"),
        "email": getenv_required("B12_EMAIL"),
        "name": getenv_required("B12_NAME"),
        "repository_link": getenv_required("B12_REPOSITORY_LINK"),
        "resume_link": getenv_required("B12_RESUME_LINK"),
        "timestamp": timestamp,
    }
    return payload


def canonical_json_bytes(payload: dict) -> bytes:
    """
    Return the canonical JSON representation (sorted keys, compact separators,
    UTF-8 encoded, no extra whitespace).
    """
    body_str = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return body_str.encode("utf-8")


def compute_signature(body: bytes, signing_secret: str) -> str:
    """
    Compute the HMAC-SHA256 signature for the given body using the signing secret.

    Returns the value for the X-Signature-256 header, e.g. 'sha256=<hex-digest>'.
    """
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        msg=body,
        digestmod=hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def post_submission(body: bytes, signature_header: str) -> dict:
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Signature-256": signature_header,
    }

    req = Request(B12_SUBMISSION_URL, data=body, headers=headers, method="POST")

    try:
        with urlopen(req) as resp:
            resp_body = resp.read().decode("utf-8")
            return json.loads(resp_body)
    except HTTPError as e:
        print(f"HTTP error: {e.code} {e.reason}", file=sys.stderr)
        try:
            err_body = e.read().decode("utf-8")
            print(f"Response body: {err_body}", file=sys.stderr)
        except Exception:
            pass
        sys.exit(1)
    except URLError as e:
        print(f"Request failed: {e.reason}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Failed to parse JSON response: {e}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    # The signing secret must be exactly 'hello-there-from-b12'. To avoid
    # hard-coding secrets in the repository, it is read from an environment
    # variable and should be configured in the CI system's secret storage.
    signing_secret = getenv_required("B12_SIGNING_SECRET")

    payload = build_payload()
    body = canonical_json_bytes(payload)
    signature_header = compute_signature(body, signing_secret)

    response = post_submission(body, signature_header)

    # Expected shape: {"success": true, "receipt": "your-submission-receipt"}
    if not response.get("success"):
        print(f"Submission failed: {response}", file=sys.stderr)
        sys.exit(1)

    receipt = response.get("receipt")
    if not isinstance(receipt, str):
        print(f"Missing receipt in response: {response}", file=sys.stderr)
        sys.exit(1)

    # Print only the receipt, as requested.
    print(receipt)


if __name__ == "__main__":
    main()

