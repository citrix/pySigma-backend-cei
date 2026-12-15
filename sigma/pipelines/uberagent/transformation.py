from dataclasses import dataclass, field
from typing import Optional, Union, List, Tuple

from sigma.exceptions import SigmaTransformationError
from sigma.processing.transformations import (
    DetectionItemFailureTransformation,
    FieldMappingTransformation,
    PreprocessingTransformation,
)
from sigma.processing.transformations.base import ValueTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule, SigmaLogSource
from sigma.types import SigmaBool, SigmaExpansion, SigmaFieldReference, SigmaNumber, SigmaString, SigmaType

from sigma.pipelines.uberagent.field import FieldType


@dataclass
class FieldMappingTransformationLowercase(FieldMappingTransformation):
    """
    Represents a transformation that maps fields using case-insensitive comparison.

    This class extends the basic `FieldMappingTransformation` by allowing field mapping
    to be performed in a case-insensitive manner.

    Methods:
    - apply_field_name(field): Fetches the mapped value(s) using case-insensitive field names.
    """

    def apply_field_name(self, field: Optional[str]) -> Union[None, str, List[str]]:
        """
        Retrieve the mapping for the provided field using case-insensitive comparison.

        The field name is transformed to lowercase before attempting to fetch its mapping.
        This ensures that the field mapping is case-insensitive.

        Parameters:
        - field (str): The field name for which the mapping should be fetched.

        Returns:
        - Union[None, str, List[str]]: Returns the mapped value(s) for the field. It could be None
                                       (if no mapping exists), a string (single mapping), or a list
                                       of strings (multiple mappings).
        """
        if field is None:
            return self.mapping.get(field)
        return super().apply_field_name(field.lower())

    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> Union[SigmaDetection, SigmaDetectionItem, None]:
        referenced_mappings: List[Tuple[str, List[str]]] = []
        for value in detection_item.value:
            if isinstance(value, SigmaFieldReference) and (
                self.processing_item is None or self.processing_item.match_field_in_value(value)
            ):
                mapped = self.apply_field_name(value.field)
                if mapped is not None and (
                    self.processing_item is None or self.processing_item.match_field_name(value.field)
                ):
                    referenced_mappings.append(
                        (value.field, [mapped] if isinstance(mapped, str) else list(mapped))
                    )

        result = super().apply_detection_item(detection_item)

        if result is not None and self._pipeline is not None:
            for orig_field, mapped_fields in referenced_mappings:
                self._pipeline.field_mappings.add_mapping(orig_field, mapped_fields)

        return result


@dataclass
class FieldValueTypeTransformation(ValueTransformation):
    """
    Coerces literal values in a detection item to match the uAQL type of the target field.

    uAQL does not coerce types across string, integer, and boolean comparisons:
    - String fields: numeric and boolean literals are converted to plain SigmaString values.
    - Boolean fields: plain case-insensitive "true"/"false" strings are converted to SigmaBool values.
    """

    target_type: FieldType

    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> Optional[SigmaDetectionItem]:
        if (
            self.processing_item is not None
            and not self.processing_item.match_field_name(detection_item.field)
        ):
            return None
        return super().apply_detection_item(detection_item)

    def _convert_scalar(self, val: SigmaType) -> Optional[SigmaType]:
        if self.target_type == FieldType.STRING:
            if isinstance(val, SigmaNumber):
                return SigmaString.from_str(str(val))
            if isinstance(val, SigmaBool):
                return SigmaString.from_str("true" if val.boolean else "false")
            return None

        if self.target_type == FieldType.BOOLEAN:
            if isinstance(val, SigmaString) and not val.contains_special():
                plain = val.to_plain().lower()
                if plain == "true":
                    return SigmaBool(True)
                if plain == "false":
                    return SigmaBool(False)
            return None

        return None

    def apply_value(self, field: Optional[str], val: SigmaType) -> Optional[SigmaType]:
        if isinstance(val, SigmaExpansion):
            converted_values = []
            modified = False
            for entry in val.values:
                converted = self.apply_value(field, entry)
                if converted is not None:
                    converted_values.append(converted)
                    modified = True
                else:
                    converted_values.append(entry)
            return SigmaExpansion(converted_values) if modified else None

        return self._convert_scalar(val)


@dataclass
class FieldDetectionItemFailureTransformation(DetectionItemFailureTransformation):
    """
    A transformation that raises an error for a specific Sigma detection item.

    When the transformation is applied, it raises a `SigmaTransformationError` with
    a specified error message. This class is intended for situations where a detection
    item is known to be unsupported or problematic and needs to be flagged during
    processing.

    Attributes:
    - message (str): The error message template that will be formatted with the
                     detection item's field and raised as a `SigmaTransformationError`.

    Methods:
    - apply_detection_item: Applies the transformation to a given Sigma detection item.
    """
    message: str

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        """
        Applies the transformation to the provided detection item.

        This method raises a `SigmaTransformationError` using the `message` attribute
        formatted with the detection item's field.

        Parameters:
        - detection_item (SigmaDetectionItem): The Sigma detection item to be transformed.

        Raises:
        - SigmaTransformationError: Raised with the formatted message.
        """
        field_name = detection_item.field
        if (
            self.processing_item is not None
            and not self.processing_item.match_field_name(detection_item.field)
        ):
            for value in detection_item.value:
                if isinstance(value, SigmaFieldReference) and self.processing_item.match_field_in_value(value):
                    field_name = value.field
                    break

        raise SigmaTransformationError(
            self.message.format(field_name),
            source=detection_item.source,
        )


class ReferencedFieldTransformation(PreprocessingTransformation):
    """
    Store the active pipeline's final field mappings in the pipeline state.
    """
    def apply(self, rule: SigmaRule) -> None:
        """
        Applies the transformation on the `field_mappings` of the given `pipeline`.

        The method performs the following transformations:
        - Checks if each value in `field_mappings` is of type set. Raises a `TypeError` otherwise.
        - Checks if each set contains exactly one element. Raises a `ValueError` otherwise.
        - Converts the single element in the set to a string and appends it to a list.
        - Stores the list of transformed fields in the `state` of the `pipeline` under the key "Fields".

        Parameters:
        - rule (SigmaRule): The Sigma rule that is being processed (not used in this transformation).

        Raises:
        - TypeError: If a value in `field_mappings` is not of type set.
        - ValueError: If a set in `field_mappings` does not contain exactly one element.

        Returns:
        - None
        """
        super().apply(rule)
        if self._pipeline is None:
            raise SigmaTransformationError("Transformation pipeline is not set.")

        fields: List[str] = []
        for key in self._pipeline.field_mappings.keys():
            value = self._pipeline.field_mappings[key]

            # Check if value is of type set
            if not isinstance(value, set):
                raise TypeError(f"Expected a set for key '{key}', but got {type(value).__name__} instead.")

            # Check if set contains exactly one element
            if len(value) != 1:
                raise ValueError(
                    f"Expected a set with exactly one element for key '{key}', but got {len(value)} elements instead.")

            value_str = str(list(value)[0])  # Convert set to list and get the first element
            if value_str not in fields:
                fields.append(value_str)
        self._pipeline.state["Fields"] = fields

@dataclass
class ChangeLogsourceCategoryTransformation(PreprocessingTransformation):
    """
    A class used to replace the log source category in a Sigma rule.

    This class extends the `PreprocessingTransformation` class and overrides the `apply` method
    to replace the `logsource` category of a given `SigmaRule` with a new category
    defined in the transformation parameters.

    Attributes:
    - category (Optional[str]): The new log source category to be set. Default is None.
    """
    category: Optional[str] = field(default=None)


    """
    Applies the transformation on the `logsource` of the given `rule`.

    The method performs the following transformations:
    - Replaces the `logsource` category of the `rule` with the `category` specified
        in the transformation parameters, while keeping the `product` and `service`
        unchanged.

    Parameters:
    - rule (SigmaRule): The Sigma rule whose `logsource` category is to be replaced.

    Returns:
    - None
    """
    def apply(self, rule: SigmaRule) -> None:
        super().apply(rule)
        logsource = SigmaLogSource(self.category, rule.logsource.product, rule.logsource.service)
        rule.logsource = logsource


# Convenience to explicitly force Windows logsource product.
@dataclass
class ChangeLogsourceCategoryTransformationWindows(PreprocessingTransformation):
    """
    A class used to explicitly set the log source product to 'windows' in a Sigma rule.

    This class extends the `PreprocessingTransformation` class and overrides the `apply` method
    to replace the `logsource` product of a given `SigmaRule` with 'windows', while
    keeping the `category` and `service` unchanged.

    Usage:
    Convenience to explicitly force the log source product to 'windows'.
    """
    def apply(self, rule: SigmaRule) -> None:
        """
        Applies the transformation on the `logsource` of the given `rule`.

        The method performs the following transformation:
        - Replaces the `logsource` product of the `rule` with 'windows', while keeping
          the `category` and `service` unchanged.

        Parameters:
        - rule (SigmaRule): The Sigma rule whose `logsource` product is to be replaced with 'windows'.

        Returns:
        - None
        """
        super().apply(rule)
        logsource = SigmaLogSource(rule.logsource.category, "windows", rule.logsource.service)
        rule.logsource = logsource
