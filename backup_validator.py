import hashlib
import json
import shutil
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import renga_client as rc
from crypto_report import canonical_bytes, is_vulnerable_encryption, sha256_hex
from logger_utils import BASE_DIR, get_logger

BACKUP_DIR = BASE_DIR / "backups"
ARTIFACTS_DIR = BASE_DIR / "audit_artifacts"
TARGET = "AES-256"

log = get_logger("backup")


class BackupError(Exception):
    pass


def artifact(name):
    return ARTIFACTS_DIR / name


def file_hash(path):
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _manifest_path():
    return BACKUP_DIR / "manifest.json"


def _read_manifest():
    try:
        return json.loads(_manifest_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise BackupError(f"Манифест резервных копий повреждён: {exc}") from exc


def project_file(project):
    path = Path(project.FilePath or "")
    if not path.is_file():
        raise BackupError("Файл проекта не найден: проект не сохранён на диске")
    return path


def backup_model(project, reason="manual"):
    source = project_file(project)
    if project.HasUnsavedChanges():
        log.warning("В проекте есть несохранённые изменения: копируется последнее сохранённое состояние")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    target = BACKUP_DIR / f"{source.stem}__{datetime.now():%Y%m%d_%H%M%S_%f}{source.suffix}"
    shutil.copy2(source, target)
    digest = file_hash(target)
    if digest != file_hash(source):
        target.unlink(missing_ok=True)
        raise BackupError("SHA-256 копии не совпадает с оригиналом")
    entries = _read_manifest()
    entries.append({"created": datetime.now().isoformat(timespec="seconds"), "reason": reason,
                    "source": str(source), "backup": target.name, "sha256": digest})
    _manifest_path().write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    log.info("Резервная копия создана: %s -> %s (SHA-256 %s, %s)", source.name, target.name, digest, reason)
    return target


def list_backups(model_name=None):
    entries = _read_manifest()
    if model_name:
        entries = [e for e in entries if Path(e["source"]).name == model_name]
    return entries


def restore_backup(app, backup=None):
    project = rc.get_project(app)
    source = project_file(project)
    entries = list_backups(source.name)
    if backup:
        entries = [e for e in entries if e["backup"] == Path(backup).name]
    if not entries:
        raise BackupError(f"Нет резервной копии для {source.name}")
    entry = entries[-1] if backup else entries[0]
    path = BACKUP_DIR / entry["backup"]
    if not path.is_file() or file_hash(path) != entry["sha256"]:
        raise BackupError(f"Резервная копия {path.name} отсутствует или повреждена")
    if project.HasActiveOperation():
        raise BackupError("В проекте выполняется операция, откат невозможен")
    safety = backup_model(project, f"before rollback to {path.name}")
    if app.CloseProject(True) != 0:
        raise BackupError("Renga не закрыла проект")
    try:
        shutil.copy2(path, source)
    finally:
        code = app.OpenProject(str(source))
    if code != 0:
        raise BackupError(f"Файл восстановлен, но Renga не открыла проект (код {code})")
    log.info("Откат выполнен: %s восстановлен из %s (страховочная копия %s)", source.name, path.name, safety.name)
    return path


def snapshot_from_audit(audit):
    objects = {str(o.id): {k: v for k, v in asdict(o).items() if k != "id"} for o in audit.objects}
    return {"project_path": audit.project_path, "created": datetime.now().isoformat(timespec="seconds"),
            "objects": objects, "objects_sha256": sha256_hex(canonical_bytes(objects))}


def take_snapshot(project):
    return snapshot_from_audit(rc.audit_project(project))


def save_snapshot(snapshot, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    log.info("Снимок модели сохранён: %s (%d объектов)", path.name, len(snapshot["objects"]))
    return path


def load_snapshot(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if sha256_hex(canonical_bytes(data["objects"])) != data.get("objects_sha256"):
        raise ValueError(f"Снимок {Path(path).name} изменён вручную")
    return data


def compare_snapshots(baseline, current, allowed_ids=()):
    issues = []
    base, cur = baseline["objects"], current["objects"]
    for obj_id in sorted(cur.keys() - base.keys(), key=int):
        issues.append(f"Новый объект id={obj_id} ({cur[obj_id]['name']})")
    for obj_id in sorted(base.keys() - cur.keys(), key=int):
        issues.append(f"Удалён объект id={obj_id} ({base[obj_id]['name']})")
    for obj_id in sorted(base.keys() & cur.keys(), key=int):
        for key, before in base[obj_id].items():
            after = cur[obj_id].get(key)
            if before == after:
                continue
            if (key == "encryption_status" and int(obj_id) in allowed_ids
                    and after == TARGET and is_vulnerable_encryption(before)):
                continue
            issues.append(f"Изменено вручную: id={obj_id} {key}: {before!r} -> {after!r}")
    return issues


def compare_report_with_model(report, current):
    model_secret = {int(i) for i, o in current["objects"].items() if rc.is_top_secret(o["security_level"])}
    report_secret = {e["id"] for e in report["top_secret"]}
    issues = [f"В отчёте id={i} отмечен Top_Secret, но в модели он отсутствует или не Top_Secret"
              for i in sorted(report_secret - model_secret)]
    issues += [f"Top_Secret объект id={i} отсутствует в отчёте" for i in sorted(model_secret - report_secret)]
    return issues


def validate_model(project, report=None):
    current = take_snapshot(project)
    issues = []
    baseline_path = artifact("model_baseline.json")
    if baseline_path.is_file():
        allowed = {e["id"] for e in report["vulnerable_objects"]} if report else set()
        issues += compare_snapshots(load_snapshot(baseline_path), current, allowed)
    else:
        log.warning("Эталонный снимок не найден: сначала выполните пункт 1 (аудит)")
    if report is not None:
        issues += compare_report_with_model(report, current)
    for issue in issues:
        log.error("[VALIDATION] %s", issue)
    if issues:
        log.error("Валидация модели НЕ пройдена: нарушений %d", len(issues))
    else:
        log.info("Валидация модели пройдена (%d объектов)", len(current["objects"]))
    return issues
