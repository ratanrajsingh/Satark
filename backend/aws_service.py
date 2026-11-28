"""Optional AWS Comprehend & Amazon Bedrock integration with safe local fallback.

Enable by setting environment variables:
  SATARK_ENABLE_AWS=true
  AWS_REGION=ap-south-1
"""

from __future__ import annotations

import json
import os
from typing import Any


def aws_is_enabled() -> bool:
    """Return True only when explicit opt-in flag is enabled."""
    return os.getenv("SATARK_ENABLE_AWS", "false").strip().lower() == "true"


def analyze_with_aws_optional(
    text: str,
    risk_level: str,
    risk_score: int,
    reasons: list[dict[str, Any]],
) -> dict[str, Any]:
    """Optionally enrich analysis using Amazon Comprehend & Amazon Bedrock.

    Always falls back cleanly without failing if AWS credentials or model access
    are unavailable (preventing live demo failures or unexpected charges).
    """
    status: dict[str, Any] = {
        "mode": "local-hybrid",
        "comprehend_used": False,
        "bedrock_used": False,
        "comprehend_sentiment": None,
        "bedrock_summary": None,
        "note": "Running in Local-First Hybrid Mode (zero AWS cost). Set SATARK_ENABLE_AWS=true to activate Comprehend & Bedrock.",
    }

    if not aws_is_enabled() or not text.strip():
        return status

    try:
        import boto3  # type: ignore

        region = os.getenv("SATARK_AWS_REGION") or os.getenv("AWS_REGION", "ap-south-1")
        comprehend = boto3.client("comprehend", region_name=region)
        comp_resp = comprehend.detect_sentiment(Text=text[:4500], LanguageCode="en")
        status["comprehend_used"] = True
        status["comprehend_sentiment"] = comp_resp.get("Sentiment")
        status["mode"] = "aws-enriched"
    except Exception as exc:  # noqa: BLE001
        status["comprehend_error"] = str(exc)

    try:
        import boto3  # type: ignore

        bedrock_region = os.getenv("BEDROCK_REGION", "us-east-1")
        model_id = os.getenv("BEDROCK_MODEL_ID", "anthropic.claude-3-haiku-20240307-v1:0")
        bedrock = boto3.client("bedrock-runtime", region_name=bedrock_region)
        reason_lines = "; ".join(r.get("en", "") for r in reasons[:4])
        prompt = (
            f"Explain to a parent in 2 simple sentences why this message/link scored "
            f"{risk_score}/100 ({risk_level}). Signals: {reason_lines}. Input: {text[:400]}"
        )
        body = json.dumps(
            {
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": 120,
                "messages": [{"role": "user", "content": prompt}],
            }
        )
        resp = bedrock.invoke_model(modelId=model_id, body=body)
        payload = json.loads(resp["body"].read())
        content = payload.get("content", [{}])[0].get("text")
        if content:
            status["bedrock_used"] = True
            status["bedrock_summary"] = content.strip()
            status["mode"] = "aws-enriched"
    except Exception as exc:  # noqa: BLE001
        status["bedrock_error"] = str(exc)

    return status
