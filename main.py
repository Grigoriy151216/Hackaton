import argparse
import sys

from logger_utils import get_logger, setup_console

setup_console()

import backup_validator as bv
import crypto_report as cr
import remediation as rm
import renga_client as rc

log = get_logger("main")
YES = {"y", "yes", "д", "да"}


def audit(args):
    result = rc.run_inventory()
    if result is None:
        return 2
    report = cr.build_report(result.objects)
    cr.save_report(report)
    bv.save_snapshot(bv.snapshot_from_audit(result), bv.artifact("model_baseline.json"))
    print(f"Top_Secret: {len(report['top_secret'])}, уязвимых: {len(report['vulnerable_objects'])}. "
          f"Созданы report.json и report.sha256")
    return 0


def verify(args):
    return 0 if cr.verify_integrity() else 1


def remediate(args):
    result = rm.remediate(dry_run=args.dry_run)
    print(result.message)
    return result.code


def validate_and_rollback(args):
    project = rc.get_project()
    report = cr.load_verified_report()
    issues = bv.validate_model(project, report)
    if report is None:
        issues.append("report.json не прошёл проверку целостности")
    print("Валидация пройдена" if not issues else f"Найдено нарушений: {len(issues)}")

    rollback = args.rollback
    if args.interactive and not rollback:
        backups = bv.list_backups(bv.project_file(project).name)
        if not backups:
            print("Резервных копий для этой модели нет, откат невозможен")
        else:
            for i, entry in enumerate(backups):
                print(f"  {i}. {entry['created']}  {entry['backup']}  ({entry['reason']})")
            rollback = input("Откатить модель к исходной копии (0)? [y/N]: ").strip().lower() in YES
    if rollback:
        restored = bv.restore_backup(rc.connect(), args.backup)
        print(f"Модель восстановлена из {restored.name}")
        return 0
    return 0 if not issues else 1


ACTIONS = {
    "1": ("Аудит модели и генерация отчёта + хеша", audit),
    "2": ("Проверка целостности отчёта", verify),
    "3": ("Бэкап и безопасное исправление", remediate),
    "4": ("Валидация и откат", validate_and_rollback),
}


def run(action, args):
    try:
        return ACTIONS[action][1](args)
    except rc.RengaError as exc:
        log.error("%s", exc)
        return 2
    except rc.COM_ERROR as exc:
        log.error("Ошибка COM: %s", exc)
        return 2
    except (bv.BackupError, cr.ReportValidationError, OSError, ValueError) as exc:
        log.error("%s", exc)
        return 1
    except Exception as exc:
        log.exception("Непредвиденная ошибка: %s", exc)
        return 3


def menu(args):
    args.interactive = True
    while True:
        print("\n=== Renga SDK: Security Quest ===")
        for key, (title, _) in ACTIONS.items():
            print(f" {key}. {title}")
        print(" 0. Выход")
        choice = input("Выберите пункт: ").strip()
        if choice in ("0", ""):
            return 0
        if choice in ACTIONS:
            print(f"[код завершения: {run(choice, args)}]")
        else:
            print("Нет такого пункта")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Renga SDK: Security Quest. Без аргументов открывается меню.",
        epilog="1 — аудит и генерация отчёта + хеша; 2 — проверка целостности; "
               "3 — бэкап и безопасное исправление; 4 — валидация и откат")
    parser.add_argument("action", nargs="?", choices=ACTIONS, help="номер пункта")
    parser.add_argument("--dry-run", action="store_true", help="пункт 3: показать план без изменений")
    parser.add_argument("--rollback", action="store_true", help="пункт 4: откатить модель к резервной копии")
    parser.add_argument("--backup", help="пункт 4: имя файла резервной копии (по умолчанию исходная)")
    args = parser.parse_args(argv)
    args.interactive = False
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        return run(args.action, args) if args.action else menu(args)
    except (KeyboardInterrupt, EOFError):
        print("\nПрервано")
        return 130


if __name__ == "__main__":
    sys.exit(main())
