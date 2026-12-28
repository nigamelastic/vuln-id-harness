"""Domain errors for vidh."""


class VidhError(Exception):
    """Base error for all expected vidh failures (CLI converts these to exit code 1)."""


class NotFoundError(VidhError):
    pass


class SchemaError(VidhError):
    pass


class StateTransitionError(VidhError):
    pass


class GateError(VidhError):
    pass


class LabSafetyError(VidhError):
    pass


class CardValidationError(VidhError):
    pass


class SafetyGateError(VidhError):
    pass
