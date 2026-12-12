from dataclasses import dataclass

from logger_utils import get_logger

PROG_ID = "Renga.Application.1"
SECURITY_LEVEL = "Security_Level"
ENCRYPTION_STATUS = "Encryption_Status"
TOP_SECRET = "Top_Secret"

log = get_logger("audit")

try:
    from pywintypes import com_error as COM_ERROR
except ImportError:
    class COM_ERROR(Exception):
        pass


class RengaError(Exception):
    pass


class ProjectNotOpenError(RengaError):
    pass


@dataclass
class ModelObject:
    id: int
    name: str
    object_type: str
    security_level: str | None
    encryption_status: str | None


@dataclass
class Audit:
    project_path: str
    security_guid: str | None
    encryption_guid: str | None
    objects: list

    @property
    def top_secret(self):
        return [o for o in self.objects if is_top_secret(o.security_level)]


def is_top_secret(value):
    return value is not None and value.strip() == TOP_SECRET


def connect():
    try:
        import win32com.client
    except ImportError as exc:
        raise RengaError("Не установлен pywin32: выполните pip install -r requirements.txt") from exc
    try:
        return win32com.client.GetActiveObject(PROG_ID)
    except COM_ERROR as exc:
        raise RengaError("Renga не запущена или недоступна через COM") from exc


def get_project(app=None):
    if app is None:
        app = connect()
    try:
        project = app.Project if app.HasProject() else None
    except COM_ERROR as exc:
        raise RengaError(f"Ошибка COM при получении проекта: {exc}") from exc
    if project is None:
        raise ProjectNotOpenError("В Renga не открыт проект. Откройте модель .rnp и повторите запуск.")
    return project


def objects(project):
    collection = project.Model.GetObjects()
    return [collection.GetByIndex(i) for i in range(collection.Count)]


def get_property(obj, guid, container=None):
    if not guid:
        return None
    if container is None:
        container = obj.GetProperties()
    return container.GetS(guid) if container.ContainsS(guid) else None


def read_value(obj, guid, container=None):
    prop = get_property(obj, guid, container)
    if prop is None or not prop.HasValue():
        return None
    return prop.GetStringValue() or ""


def display_name(obj):
    return (obj.Name or "").strip() or f"Object_{obj.Id}"


def resolve_guid(project, name, objs):
    manager = project.PropertyManager
    ids = (manager.GetPropertyIdS(i) for i in range(manager.PropertyCount))
    guids = [g for g in ids if (manager.GetPropertyNameS(g) or "").strip() == name]
    if not guids:
        log.warning("Свойство %s не зарегистрировано в проекте", name)
        return None
    if len(guids) == 1:
        return guids[0]

    def score(guid):
        props = [get_property(o, guid) for o in objs]
        return sum(p is not None and bool(p.HasValue()) for p in props), sum(p is not None for p in props)

    scores = {g: score(g) for g in guids}
    best = max(guids, key=scores.get)
    log.warning("Найдено %d свойств %s, используется %s (заполнено у %d объектов)",
                len(guids), name, best, scores[best][0])
    return best


def property_guids(project, objs):
    return resolve_guid(project, SECURITY_LEVEL, objs), resolve_guid(project, ENCRYPTION_STATUS, objs)


def audit_project(project):
    try:
        objs = objects(project)
        security_guid, encryption_guid = property_guids(project, objs)
        items = []
        for obj in objs:
            container = obj.GetProperties()
            items.append(ModelObject(int(obj.Id), display_name(obj), obj.ObjectTypeS,
                                     read_value(obj, security_guid, container),
                                     read_value(obj, encryption_guid, container)))
        return Audit(project.FilePath or "", security_guid, encryption_guid, items)
    except COM_ERROR as exc:
        raise RengaError(f"Ошибка COM при обходе модели: {exc}") from exc


def run_inventory(project=None):
    try:
        result = audit_project(project if project is not None else get_project())
    except RengaError as exc:
        log.error("%s", exc)
        return None
    log.info("Проект: %s; объектов в модели: %d", result.project_path, len(result.objects))
    log.info("Этап 1. Найдено объектов с %s = %s: %d", SECURITY_LEVEL, TOP_SECRET, len(result.top_secret))
    for obj in result.top_secret:
        log.info("  [TOP_SECRET] id=%d name=%s", obj.id, obj.name)
    return result
