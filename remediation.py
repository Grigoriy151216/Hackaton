import uuid
from dataclasses import dataclass, field

import backup_validator as bv
import crypto_report as cr
import renga_client as rc
from logger_utils import get_logger, log_change

TARGET = "AES-256"
STRING_TYPE = 2
OK, REFUSED, RENGA_ERROR = 0, 1, 2

log = get_logger("remediation")


@dataclass
class Result:
    code: int
    message: str
    changed: list = field(default_factory=list)
    skipped: list = field(default_factory=list)


def _finish(code, message, level="info", **extra):
    getattr(log, level)(message)
    return Result(code, message, **extra)


def _validate_targets(objs, report, security_guid):
    if security_guid is None:
        raise ValueError("в проекте нет свойства Security_Level")
    by_id = {int(o.Id): o for o in objs}
    targets, problems = [], []
    for entry in report["vulnerable_objects"]:
        obj = by_id.get(entry["id"])
        level = rc.read_value(obj, security_guid) if obj is not None else None
        if obj is None:
            problems.append(f"id={entry['id']} отсутствует в модели")
        elif not rc.is_top_secret(level):
            problems.append(f"id={entry['id']} имеет Security_Level={level!r}")
        else:
            targets.append(obj)
    if problems:
        raise ValueError("; ".join(problems))
    return targets


def _ensure_property(project, guid, object_types):
    manager = project.PropertyManager
    if guid is None:
        guid = "{" + str(uuid.uuid4()).upper() + "}"
        manager.RegisterPropertyS(guid, rc.ENCRYPTION_STATUS, STRING_TYPE)
        log.warning("Свойство %s зарегистрировано в проекте: %s", rc.ENCRYPTION_STATUS, guid)
    for object_type in object_types:
        if not manager.IsPropertyAssignedToTypeS(guid, object_type):
            manager.AssignPropertyToTypeS(guid, object_type)
            log.warning("Свойство %s назначено типу %s", rc.ENCRYPTION_STATUS, object_type)
    return guid


def remediate(project=None, report_path=cr.REPORT_PATH, hash_path=cr.HASH_PATH,
              backup=True, save=True, dry_run=False):
    log.info("=== Запуск исправления (dry_run=%s) ===", dry_run)
    report = cr.load_verified_report(report_path, hash_path)
    if report is None:
        return _finish(REFUSED, "Отчёт не прошёл проверку, изменения ЗАПРЕЩЕНЫ", "error")
    if not report["vulnerable_objects"]:
        return _finish(OK, "В отчёте нет уязвимых объектов")

    try:
        if project is None:
            project = rc.get_project()
        if project.HasActiveOperation():
            return _finish(RENGA_ERROR, "В проекте уже выполняется другая операция", "error")
        objs = rc.objects(project)
        security_guid, encryption_guid = rc.property_guids(project, objs)
        plan, skipped = [], []
        for obj in _validate_targets(objs, report, security_guid):
            before = rc.read_value(obj, encryption_guid)
            name = rc.display_name(obj)
            if (before or "").strip() == TARGET:
                skipped.append(obj.Id)
                log_change(log, obj.Id, name, before, before, "без изменений: уже исправлено")
            else:
                plan.append((obj, name, before))
    except ValueError as exc:
        return _finish(REFUSED, f"Валидация не пройдена, изменения ЗАПРЕЩЕНЫ: {exc}", "error")
    except rc.RengaError as exc:
        return _finish(RENGA_ERROR, str(exc), "error")
    except rc.COM_ERROR as exc:
        return _finish(RENGA_ERROR, f"Ошибка COM: {exc}", "error")

    if not plan:
        return _finish(OK, f"Все объекты из отчёта ({len(skipped)}) уже имеют {TARGET}, изменений не требуется",
                       skipped=skipped)
    if dry_run:
        for obj, name, before in plan:
            log_change(log, obj.Id, name, before, TARGET, "dry-run: будет изменено")
        return _finish(OK, f"Dry-run: будет изменено объектов: {len(plan)}", skipped=skipped)

    try:
        bv.save_snapshot(bv.take_snapshot(project), bv.artifact("model_before_remediation.json"))
        if backup:
            bv.backup_model(project, "before remediation")
    except (bv.BackupError, OSError) as exc:
        return _finish(REFUSED, f"Не удалось создать резервную копию, изменения ЗАПРЕЩЕНЫ: {exc}", "error")

    operation = project.CreateOperation()
    operation.Start()
    try:
        guid = _ensure_property(project, encryption_guid, {obj.ObjectTypeS for obj, _, _ in plan})
        for obj, _, _ in plan:
            rc.get_property(obj, guid).SetStringValue(TARGET)
        operation.Apply()
    except Exception as exc:
        operation.Rollback()
        for obj, name, before in plan:
            log_change(log, obj.Id, name, before, before, "НЕ изменено: транзакция откатана")
        return _finish(RENGA_ERROR, f"Ошибка в транзакции, изменения откатаны: {exc}", "error", skipped=skipped)

    changed = []
    for obj, name, before in plan:
        after = rc.read_value(obj, guid)
        log_change(log, obj.Id, name, before, after, "изменено" if after == TARGET else "ОШИБКА: не применилось")
        if after == TARGET:
            changed.append(obj.Id)

    if save:
        if project.Save() == 0:
            log.info("Проект сохранён: %s", project.FilePath)
        else:
            log.error("Renga не сохранила проект")
    bv.save_snapshot(bv.take_snapshot(project), bv.artifact("model_after_remediation.json"))

    code = OK if len(changed) == len(plan) else RENGA_ERROR
    return _finish(code, f"Исправлено объектов: {len(changed)}, пропущено (уже {TARGET}): {len(skipped)}",
                   changed=changed, skipped=skipped)
