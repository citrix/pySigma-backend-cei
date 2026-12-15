import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaLevelError, SigmaTransformationError, SigmaTitleError

from sigma.backends.uberagent import uberagent
from sigma.backends.uberagent.exceptions import MissingPropertyException, MissingFunctionException
from sigma.pipelines.uberagent import uberagent as uberagent_pipeline, uberagent600, uberagent610, uberagent620, uberagent700, uberagent710, uberagent720, uberagent730, uberagent740, uberagent750, uberagent800, uberagent_develop


def test_ua_windows():
    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']

def test_ua_macos():
    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: macos
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_rule_process_creation():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'RiskScore = 75\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test" and Process.Hash.IMP == "test"\n' \
        'GenericProperty1 = Process.Hash.IMP\n'

    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            id: 01234567-1234-5678-1234-567890123456
            status: test
            level: high
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                    Imphash: test
                condition: sel
        """), "conf"
    ) == [expected]


def test_rule_requires_id():
    with pytest.raises(MissingPropertyException):
        uberagent(processing_pipeline=uberagent_pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: process_creation
                detection:
                    sel:
                        Image: test
                    condition: sel
            """), "conf")


def test_rule_requires_title():
    with pytest.raises(SigmaTitleError):
        uberagent(processing_pipeline=uberagent_pipeline()).convert(
            SigmaCollection.from_yaml("""
                id: 01234567-1234-5678-1234-567890123456
                status: test
                logsource:
                    product: windows
                    category: process_creation
                detection:
                    sel:
                        Image: test
                    condition: sel
            """), "conf")


def test_rule_description():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n'

    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]


def test_rule_annotation():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Annotation = {"mitre_attack": ["T0001", "T0002"]}\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n'

    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            tags:
                - attack.t0001
                - attack.t0002
                - attack.defense_evasion
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]


def test_rule_annotation_with_author():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        '# Author: Unit Test\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Annotation = {"mitre_attack": ["T0001", "T0002"], "author": "Unit Test"}\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n'

    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            author: Unit Test
            tags:
                - attack.t0001
                - attack.t0002
                - attack.defense_evasion
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]


def test_rule_annotation_with_author_without_mitre_tags():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        '# Author: Unit Test\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Annotation = {"author": "Unit Test"}\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n'

    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            author: Unit Test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]


# Test "common" rule without specific product.
def test_rule_network_any_common():
    expected = \
        '[ThreatDetectionRule]\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Net.Any\n' \
        'Tag = test\n' \
        'RiskScore = 75\n' \
        'Query = Net.Target.Ip in ["1.1.1.1", "2.2.2.2"]\n' \
        'GenericProperty1 = Net.Target.Ip\n'

    assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            id: 01234567-1234-5678-1234-567890123456
            status: test
            level: high
            logsource:
                category: firewall
            detection:
                select_outgoing:
                    dst_ip:
                        - '1.1.1.1'
                        - '2.2.2.2'
                condition: 1 of select*
        """), "conf"
    ) == [expected]


def test_rule_unknown_risk_score():
    with pytest.raises(SigmaLevelError):
        assert uberagent(processing_pipeline=uberagent_pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                id: 01234567-1234-5678-1234-567890123456
                status: test
                level: undefined
                logsource:
                    category: firewall
                detection:
                    select_outgoing:
                        dst_ip:
                            - '1.1.1.1'
                            - '2.2.2.2'
                    condition: 1 of select*
            """), "conf"
        )


def test_rule_not_supported():
    with pytest.raises(Exception):
        assert uberagent(processing_pipeline=uberagent600()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                id: 01234567-1234-5678-1234-567890123456
                status: test
                level: high
                logsource:
                    product: macos
                    category: process_creation
                detection:
                    sel:
                        Image: test
                        CommandLine: test
                    condition: sel
            """), "conf"
        )


def test_uberagent600():
    assert uberagent(processing_pipeline=uberagent600()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent610():
    assert uberagent(processing_pipeline=uberagent610()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent620():
    assert uberagent(processing_pipeline=uberagent620()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent700():
    assert uberagent(processing_pipeline=uberagent700()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent710():
    assert uberagent(processing_pipeline=uberagent710()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent720():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent730():
    assert uberagent(processing_pipeline=uberagent730()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent740():
    assert uberagent(processing_pipeline=uberagent740()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent_develop():
    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """)
    ) == ['Process.Path == "test" and Process.CommandLine == "test"']


def test_uberagent_620_isnull():
    with pytest.raises(MissingFunctionException):
        uberagent(processing_pipeline=uberagent620()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: process_creation
                detection:
                    sel:
                        Image: null
                    condition: sel
            """), "conf")


def test_uberagent_registry_createkey():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    EventType: CreateKey
                condition: sel
        """)) == ['Reg.EventType == "CreateKey"']


def test_uberagent_registry_deletekey():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    EventType: DeleteKey
                condition: sel
        """)) == ['Reg.EventType == "DeleteKey"']


def test_uberagent_registry_renamekey():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    EventType: RenameKey
                condition: sel
        """)) == ['Reg.EventType == "RenameKey"']


def test_uberagent_registry_deletevalue():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    EventType: DeleteValue
                condition: sel
        """)) == ['Reg.EventType == "DeleteValue"']


def test_uberagent_registry_setvalue():
    assert uberagent(processing_pipeline=uberagent720()).convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    EventType: SetValue
                condition: sel
        """)) == ['Reg.EventType == "SetValue"']


def test_uberagent_registry_unsupported_createvalue():
    with pytest.raises(SigmaTransformationError):
        uberagent(processing_pipeline=uberagent720()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: registry_set
                detection:
                    sel:
                        EventType: CreateValue
                    condition: sel
            """))


def test_uberagent_registry_unsupported_renamevalue():
    with pytest.raises(SigmaTransformationError):
        uberagent(processing_pipeline=uberagent720()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: registry_set
                detection:
                    sel:
                        EventType: RenameValue
                    condition: sel
            """))


def test_reg_any_uA75():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Reg.Any\n' \
        'Tag = test\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n' \
        'Hive = HKLM,HKU\n'

    assert uberagent(processing_pipeline=uberagent750()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            logsource:
                product: windows
                category: registry_event
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]

def test_reg_event_uA80():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        '# This is a test rule.\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Reg.Key.Create\n' \
        'EventType = Reg.Value.Write\n' \
        'EventType = Reg.Key.Delete\n' \
        'EventType = Reg.Value.Delete\n' \
        'EventType = Reg.Key.Rename\n' \
        'EventType = Reg.Key.Load\n' \
        'EventType = Reg.Key.Unload\n' \
        'EventType = Reg.Key.Save\n' \
        'EventType = Reg.Key.Restore\n' \
        'EventType = Reg.Key.Replace\n' \
        'Tag = test\n' \
        'Query = Process.Path == "test" and Process.CommandLine == "test"\n' \
        'Hive = HKLM,HKU\n'

    assert uberagent(processing_pipeline=uberagent800()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            description: This is a test rule.
            status: test
            logsource:
                product: windows
                category: registry_event
            detection:
                sel:
                    Image: test
                    CommandLine: test
                condition: sel
        """), "conf") == [expected]


def test_rule_file_delete_fieldref():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        'RuleId = f01d1f70-cd41-42ec-9c0b-26dd9c22bf29\n' \
        'RuleName = Process Deletion of Its Own Executable\n' \
        'EventType = File.Delete\n' \
        'Tag = process-deletion-of-its-own-executable\n' \
        'RiskScore = 50\n' \
        'Query = File.Path == Process.Path\n' \
        'GenericProperty1 = File.Path\n'

    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Process Deletion of Its Own Executable
            id: f01d1f70-cd41-42ec-9c0b-26dd9c22bf29
            status: test
            level: medium
            logsource:
                product: windows
                category: file_delete
            detection:
                selection:
                    TargetFilename|fieldref: Image
                condition: selection
        """), "conf") == [expected]


def test_rule_fieldref_tracks_referenced_generic_property():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Query = Process.Path == Parent.Path\n' \
        'GenericProperty1 = Parent.Path\n'

    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image|fieldref: ParentImage
                condition: sel
        """), "conf") == [expected]


def test_rule_fieldref_deduplicates_mixed_case_generic_properties():
    expected = \
        '[ThreatDetectionRule platform=Windows]\n' \
        'RuleId = 01234567-1234-5678-1234-567890123456\n' \
        'RuleName = Test\n' \
        'EventType = Process.Start\n' \
        'Tag = proc-start-test\n' \
        'Query = Parent.Path == "C:\\\\a.exe" and Process.Path == Parent.Path\n' \
        'GenericProperty1 = Parent.Path\n'

    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            id: 01234567-1234-5678-1234-567890123456
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    ParentImage: 'C:\\a.exe'
                    Image|fieldref: parentimage
                condition: sel
        """), "conf") == [expected]


def test_rule_fieldref_unsupported_referenced_field():
    with pytest.raises(SigmaTransformationError, match=r"Cannot transform field <ParentUser>\."):
        uberagent(processing_pipeline=uberagent_develop()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: process_creation
                detection:
                    sel:
                        User|fieldref: ParentUser
                    condition: sel
            """))


def test_rule_string_field_coerces_numeric_and_boolean_values():
    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test Registry Value Coercion
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel_int:
                    Details: 385201
                sel_mixed:
                    Details:
                        - 0
                        - 'DWORD (0x00000000)'
                sel_bool:
                    Details: true
                condition: sel_int or sel_mixed or sel_bool
        """)) == [
            'Reg.Value.Data == "385201" or '
            'Reg.Value.Data in ["0", "DWORD (0x00000000)"] or '
            'Reg.Value.Data == "true"'
        ]


def test_rule_boolean_field_coerces_true_false_strings():
    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test Image Signed Coercion
            status: test
            logsource:
                product: windows
                category: image_load
            detection:
                sel:
                    ImageLoaded|endswith: '\\test.dll'
                    Signed: 'false'
                filter:
                    Signed: 'True'
                condition: sel and not filter
        """)) == [
            'iendswith(Image.Path, "\\\\test.dll") and Image.IsSigned == false and not Image.IsSigned == true'
        ]


def test_rule_boolean_field_preserves_non_boolean_strings_and_wildcards():
    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test Image Signed With Empty, Dash, And Wildcard
            status: test
            logsource:
                product: windows
                category: image_load
            detection:
                sel:
                    ImageLoaded|endswith: '\\test.dll'
                filter_signed:
                    Signed: 'true'
                filter_empty:
                    Signed:
                        - ''
                        - '-'
                filter_wildcard:
                    Signed|contains: 'true'
                condition: sel and not 1 of filter_*
        """)) == [
            'iendswith(Image.Path, "\\\\test.dll") and not '
            '(Image.IsSigned == true or Image.IsSigned in ["", "-"] or icontains(Image.IsSigned, "true"))'
        ]


def test_rule_boolean_field_list_and_other_categories():
    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test Process Signed Coercion
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Signed:
                        - 'true'
                        - 'false'
                condition: sel
        """)) == ['Process.IsSigned == true or Process.IsSigned == false']

    assert uberagent(processing_pipeline=uberagent_develop()).convert(
        SigmaCollection.from_yaml("""
            title: Test Network Boolean And Integer Fields
            status: test
            logsource:
                product: windows
                category: network_connection
            detection:
                sel:
                    DestinationIsIpv6: 'true'
                    DestinationPort: 443
                    SourcePort: 54321
                condition: sel
        """)) == ['Net.Target.IpIsV6 == true and Net.Target.Port == 443 and Net.Source.Port == 54321']


def test_rule_fieldref_does_not_trigger_value_coercion_on_other_field():
    from sigma.pipelines.uberagent.condition import IncludeFieldConditionLowercase
    from sigma.pipelines.uberagent.field import FieldType
    from sigma.pipelines.uberagent.transformation import FieldValueTypeTransformation
    from sigma.processing.pipeline import ProcessingItem
    from sigma.rule import SigmaDetectionItem
    from sigma.types import SigmaFieldReference, SigmaNumber

    item = ProcessingItem(
        identifier="test_coerce_str",
        transformation=FieldValueTypeTransformation(FieldType.STRING),
        field_name_conditions=[
            IncludeFieldConditionLowercase(fields=["Reg.Value.Data"])
        ],
    )
    detection_item = SigmaDetectionItem(
        field="Net.Target.Port",
        modifiers=[],
        value=[SigmaFieldReference("Reg.Value.Data"), SigmaNumber(443)],
    )
    assert item.match_detection_item(detection_item) is True
    assert item.transformation.apply_detection_item(detection_item) is None
    assert detection_item.value == [SigmaFieldReference("Reg.Value.Data"), SigmaNumber(443)]
