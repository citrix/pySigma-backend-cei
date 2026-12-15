from enum import Enum


class FieldType(Enum):
    """
    uAQL value type of an uberAgent Threat Detection Engine property.
    """

    STRING = "str"
    BOOLEAN = "bool"
    INTEGER = "int"


class Field:
    """
    Represents a field within the uberAgent pipeline.

    Each field is associated with a specific version of uberAgent and has a
    unique name which is used to identify it during rule processing.

    Attributes:
    - version (str): The version of uberAgent associated with this field.
    - name (str): The unique name of the field.
    - value_type (FieldType): The uAQL value type of the field.

    Methods:
    - __str__(): Returns the name of the field.
    """

    def __init__(self, version: str, name: str, value_type: FieldType = FieldType.STRING):
        """
        Initialize a new Field instance.

        Parameters:
        - version (str): The version of uberAgent associated with this field.
        - name (str): The unique name of the field.
        - value_type (FieldType): The uAQL value type of the field (default: STRING).
        """
        self.version = version
        self.name = name
        self.value_type = value_type

    def __str__(self) -> str:
        """
        Return the string representation of the Field object, which is its name.

        Returns:
        - str: The name of the field.
        """
        return self.name
