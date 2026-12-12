import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path

from logger_utils import BASE_DIR, get_logger, log_to_file
from renga_client import is_top_secret

REPORT_PATH = BASE_DIR / "report.json"
HASH_PATH = BASE_DIR / "report.sha256"
ISSUE = "Missing Encryption"
SECURITY_ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"
HEX64 = re.compile(r"[0-9a-f]{64}")

log = get_logger("integrity")
audit_log = get_logger("audit")


class ReportValidationError(ValueError):
    pass


def is_vulnerable_encryption(value):
    return value is None or value.strip().lower() in ("", "none")


def build_report(objects):
    top_secret, vulnerable = [], []
    for obj in sorted(objects, key=lambda o: o.id):
        if not is_top_secret(obj.security_level):
            continue
        name = obj.name.strip() or f"Object_{obj.id}"
        top_secret.append({"id": obj.id, "name": name})
        if is_vulnerable_encryption(obj.encryption_status):
            vulnerable.append({"id": obj.id, "name": name, "issue": ISSUE})
            shown = "<отсутствует>" if obj.encryption_status is None else repr(obj.encryption_status)
            audit_log.info("  [VULNERABLE] id=%d name=%s Encryption_Status=%s", obj.id, name, shown)
    audit_log.info("Этап 2. Уязвимых объектов (%s): %d из %d", ISSUE, len(vulnerable), len(top_secret))
    return {"top_secret": top_secret, "vulnerable_objects": vulnerable}


def validate_report_schema(data):
    if not isinstance(data, dict) or set(data) != {"top_secret", "vulnerable_objects"}:
        raise ReportValidationError("Ожидается объект с ключами top_secret и vulnerable_objects")
    ids = {}
    for section, keys in (("top_secret", {"id", "name"}), ("vulnerable_objects", {"id", "name", "issue"})):
        entries = data[section]
        if not isinstance(entries, list):
            raise ReportValidationError(f"{section} должен быть массивом")
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != keys:
                raise ReportValidationError(f"{section}: элемент должен содержать ключи {sorted(keys)}")
            obj_id = entry["id"]
            if type(obj_id) is not int or obj_id <= 0 or obj_id in seen:
                raise ReportValidationError(f"{section}: некорректный или повторяющийся id {obj_id!r}")
            if not isinstance(entry["name"], str) or not entry["name"].strip():
                raise ReportValidationError(f"{section}: пустое имя у id={obj_id}")
            if section == "vulnerable_objects" and entry["issue"] != ISSUE:
                raise ReportValidationError(f"vulnerable_objects: недопустимый issue у id={obj_id}")
            seen.add(obj_id)
        ids[section] = seen
    if not ids["vulnerable_objects"] <= ids["top_secret"]:
        raise ReportValidationError("vulnerable_objects содержит id, которых нет в top_secret")


def canonical_bytes(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def write_atomic(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_report(report, report_path=REPORT_PATH, hash_path=HASH_PATH):
    validate_report_schema(report)
    payload = canonical_bytes(report)
    digest = sha256_hex(payload)
    write_atomic(report_path, payload)
    write_atomic(hash_path, digest.encode("ascii"))
    log.info("Отчёт сохранён: %s, SHA-256 = %s", Path(report_path).name, digest)
    return digest


def _alert(reason):
    log.error("Проверка целостности НЕ пройдена: %s", reason)
    print(SECURITY_ALERT, flush=True)
    log_to_file(log, logging.CRITICAL, SECURITY_ALERT)
    return None


def _checked_report(report_path, hash_path):
    try:
        raw = Path(report_path).read_bytes()
        expected = Path(hash_path).read_text(encoding="ascii").strip().lower()
    except (OSError, UnicodeDecodeError) as exc:
        return _alert(f"не удалось прочитать отчёт или хеш: {exc}")
    actual = sha256_hex(raw)
    if not HEX64.fullmatch(expected) or actual != expected:
        return _alert(f"SHA-256 не совпадает: ожидался {expected}, вычислен {actual}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        return _alert(f"report.json не является корректным JSON: {exc}")
    if raw != canonical_bytes(data):
        return _alert("report.json не в канонической форме")
    log.info("Целостность отчёта подтверждена, SHA-256 = %s", actual)
    print(f"[OK] Целостность отчета подтверждена (SHA-256 {actual})", flush=True)
    return data


def verify_integrity(report_path=REPORT_PATH, hash_path=HASH_PATH):
    return _checked_report(report_path, hash_path) is not None


def load_verified_report(report_path=REPORT_PATH, hash_path=HASH_PATH):
    data = _checked_report(report_path, hash_path)
    if data is None:
        return None
    try:
        validate_report_schema(data)
    except ReportValidationError as exc:
        log.error("report.json не соответствует контракту: %s", exc)
        return None
    return data
