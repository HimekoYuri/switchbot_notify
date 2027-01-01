import base64
import hmac
import json
import os
import re
import time

import boto3

TABLE = "keyStatus"
LOCK_DEVICE_TYPES = ("WoLockPro", "WoLock")
LOCK_STATE_PATTERN = re.compile(r"[A-Za-z_]{1,32}")

MAX_EVENT_AGE_MS = 5 * 60 * 1000

client = boto3.client("dynamodb")


def normalize_id(value):
    return re.sub(r"[:-]", "", str(value or "")).upper()


def check_sender(data):
    """登録済みの鍵から届いた、新しいイベントかを確かめる。（合格か, 理由）を返す。IDは返さない"""
    sampled = data.get("timeOfSample")
    age = None
    if isinstance(sampled, (int, float)) and not isinstance(sampled, bool):
        if abs(sampled) < 100_000_000_000:  # 秒単位で届いた場合
            sampled *= 1000
        age = time.time() * 1000 - sampled
    age_text = "時刻の差なし" if age is None else f"時刻の差{age / 1000:.1f}秒"

    expected = normalize_id(os.getenv(f"DEVICE_MAC_{data['deviceType'].upper()}"))
    received = normalize_id(data.get("deviceMac"))
    if not expected:
        return False, f"機器IDが未設定、{age_text}"
    if not received:
        return False, f"機器IDの項目なし、{age_text}"
    if not hmac.compare_digest(received.encode(), expected.encode()):
        return False, f"機器IDが不一致、{age_text}"
    if age is None:
        return False, "時刻の項目なし"
    if not abs(age) <= MAX_EVENT_AGE_MS:
        return False, f"時刻が範囲外、{age_text}"
    return True, age_text


def is_sender_allowed(data):
    """照合結果を記録する。拒否が有効なときだけ、不合格のイベントを止める"""
    enforce = os.getenv("SENDER_CHECK_ENFORCE", "").strip().lower() == "true"
    try:
        passed, detail = check_sender(data)
    except Exception as error:
        passed, detail = False, f"照合中のエラー {type(error).__name__}"
    if passed:
        print(f"送信元の確認：OK（{detail}）")
        return True
    print(f"送信元の確認：NG（{detail}、{'拒否' if enforce else '記録のみ'}）")
    return not enforce


def respond(status):
    return {"statusCode": status, "body": ""}


def parse_context(event):
    """リクエスト本文からcontextを取り出す。形式が不正ならNone"""
    try:
        body = event.get("body") or ""
        if event.get("isBase64Encoded"):
            body = base64.b64decode(body).decode("utf-8")
        context = json.loads(body)["context"]
    except (ValueError, KeyError, TypeError):
        return None
    return context if isinstance(context, dict) else None


def is_valid_lock_event(lock_state, battery):
    if not isinstance(lock_state, str) or not LOCK_STATE_PATTERN.fullmatch(lock_state):
        return False
    if isinstance(battery, bool) or not isinstance(battery, (int, float)):
        return False
    return 0 <= battery <= 100


def lambda_handler(event, context):
    data = parse_context(event)
    if data is None:
        print("リクエストの形式が不正")
        return respond(400)

    device_type = data.get("deviceType")
    if device_type not in LOCK_DEVICE_TYPES:
        print("鍵の開閉ではない")
        return respond(200)

    if not is_sender_allowed(data):
        return respond(403)

    lock_state = data.get("lockState")
    battery = data.get("battery")
    if not is_valid_lock_event(lock_state, battery):
        print(f"鍵のデータが不正：{device_type}")
        return respond(400)

    key = {"position": {"S": device_type}}
    response = client.get_item(TableName=TABLE, Key=key, ConsistentRead=True)
    last_state = response.get("Item", {}).get("keyStatus", {}).get("S")

    if lock_state == last_state:
        print(f"同じ状態のため通知しない：{device_type},{lock_state}")
        return respond(200)

    print(f"状態変更検知：{device_type},{lock_state}")
    client.update_item(
        TableName=TABLE,
        Key=key,
        UpdateExpression="SET keyStatus = :new_status, battery = :new_battery",
        ExpressionAttributeValues={
            ":new_status": {"S": lock_state},
            ":new_battery": {"N": str(battery)},
        },
    )
    return respond(200)
