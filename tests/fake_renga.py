SECURITY_GUID = "{6F1D2C3A-8B4E-4A57-9C21-3E5D7A90B1F4}"
SECURITY_DECOY = "{A288D248-C715-4796-A911-83B2DCD4BDD9}"
ENCRYPTION_GUID = "{B7A94E52-0D3C-4F68-A1E9-52C8D4F6730B}"
ENCRYPTION_DECOY = "{B399E359-D826-5807-BA22-94C3EDE5CEEA}"
WALL_TYPE = "{4329112A-6B65-48D9-9DA8-ABF1F8F36327}"


class FakeComError(Exception):
    pass


class FakeProperty:
    def __init__(self, project, value=None):
        self._project = project
        self.value = value

    def HasValue(self):
        return self.value is not None

    def GetStringValue(self):
        return "" if self.value is None else self.value

    def SetStringValue(self, value):
        if not self._project.operation_active:
            raise FakeComError("Изменение вне IOperation")
        if self._project.fail_on_set:
            raise FakeComError("Сбой COM при записи")
        self.value = value


class FakeContainer:
    def __init__(self, props):
        self._props = props

    def ContainsS(self, guid):
        return guid in self._props

    def GetS(self, guid):
        return self._props.get(guid)


class FakeObject:
    def __init__(self, project, obj_id, name, props, obj_type=WALL_TYPE):
        self.Id = obj_id
        self.Name = name
        self.ObjectTypeS = obj_type
        self.props = {guid: FakeProperty(project, value) for guid, value in props.items()}

    def GetProperties(self):
        return FakeContainer(self.props)


class FakeCollection:
    def __init__(self, items):
        self._items = items

    @property
    def Count(self):
        return len(self._items)

    def GetByIndex(self, index):
        return self._items[index]


class FakeModel:
    def __init__(self, objects):
        self._objects = objects

    def GetObjects(self):
        return FakeCollection(self._objects)


class FakePropertyManager:
    def __init__(self, registered):
        self.registered = list(registered)

    @property
    def PropertyCount(self):
        return len(self.registered)

    def GetPropertyIdS(self, index):
        return self.registered[index][0]

    def GetPropertyNameS(self, guid):
        return dict(self.registered)[guid]

    def IsPropertyAssignedToTypeS(self, guid, obj_type):
        return True

    def AssignPropertyToTypeS(self, guid, obj_type):
        pass

    def RegisterPropertyS(self, guid, name, prop_type):
        self.registered.append((guid, name))


class FakeOperation:
    def __init__(self, project):
        self._project = project
        self._saved = {}
        self.applied = False
        self.rolled_back = False

    def Start(self):
        self._project.operation_active = True
        self._saved = {(o.Id, g): p.value for o in self._project.objects for g, p in o.props.items()}

    def Apply(self):
        self._project.operation_active = False
        self.applied = True

    def Rollback(self):
        for o in self._project.objects:
            for g, p in o.props.items():
                p.value = self._saved[(o.Id, g)]
        self._project.operation_active = False
        self.rolled_back = True


class FakeProject:
    FilePath = "C:/fake/project.rnp"

    def __init__(self, objects_spec, registered=None):
        self.operation_active = False
        self.fail_on_set = False
        self.operations = []
        self.objects = [FakeObject(self, *spec) for spec in objects_spec]
        self.Model = FakeModel(self.objects)
        if registered is None:
            registered = [(SECURITY_DECOY, "Security_Level"), (SECURITY_GUID, "Security_Level"),
                          (ENCRYPTION_GUID, "Encryption_Status"), (ENCRYPTION_DECOY, "Encryption_Status")]
        self.PropertyManager = FakePropertyManager(registered)

    def HasActiveOperation(self):
        return self.operation_active

    def HasUnsavedChanges(self):
        return False

    def CreateOperation(self):
        operation = FakeOperation(self)
        self.operations.append(operation)
        return operation

    def Save(self):
        return 0

    def obj(self, obj_id):
        return next(o for o in self.objects if o.Id == obj_id)

    def value(self, obj_id, guid=ENCRYPTION_GUID):
        prop = self.obj(obj_id).props.get(guid)
        return None if prop is None else prop.value

    def add(self, obj_id, name, props):
        self.objects.append(FakeObject(self, obj_id, name, props))


def quest_project():
    def wall(obj_id, level, enc):
        props = {SECURITY_DECOY: None, SECURITY_GUID: level, ENCRYPTION_DECOY: None}
        if enc != "<absent>":
            props[ENCRYPTION_GUID] = enc
        return obj_id, "Стена: 200.00 мм", props

    return FakeProject([
        (100014, "Уровень 1", {}, "{C3CE17FF-6F28-411F-B18D-74FE957B2BA8}"),
        wall(100016, "Top_Secret", "None"),
        wall(100017, "Top_Secret", None),
        wall(100019, "Top_Secret", "AES-256"),
        wall(100021, "Top_Secret", "AES-256"),
        wall(100023, "Confidential", "None"),
        wall(100025, "Public", "AES-256"),
    ])
