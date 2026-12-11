import pytest
from sigma.collection import SigmaCollection
from sigma.backends.uberagent import uberagent


@pytest.fixture
def uberAgent_backend():
    return uberagent()

@pytest.fixture
def uberAgent75_backend():
    return uberagent(backend_version="7.5.0")


@pytest.fixture
def uberAgent80_backend():
    return uberagent(backend_version="8.0.0")


def test_uberAgent_and_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """)
    ) == ['fieldA == "valueA" and fieldB == "valueB"']


def test_uberAgent_or_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """)
    ) == ['fieldA == "valueA" or fieldB == "valueB"']


# This 'and' 'or' is simplified to an in expression which is correct.
def test_uberAgent_and_or_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """)
    ) == ['(fieldA in ["valueA1", "valueA2"]) and (fieldB in ["valueB1", "valueB2"])']


def test_uberAgent_or_and_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """)
    ) == ['fieldA == "valueA1" and fieldB == "valueB1" or fieldA == "valueA2" and fieldB == "valueB2"']


# This 'in' expression cannot be simplified in uAQL as it does not support wildcards using 'in' clause.
def test_uberAgent_in_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """)
    ) == ['fieldA == "valueA" or fieldA == "valueB" or istartswith(fieldA, "valueC")']


def test_uberAgent75_in_expression(uberAgent75_backend: uberagent):
    assert uberAgent75_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """)
    ) == ['fieldA == "valueA" or fieldA == "valueB" or fieldA like r"valueC%"']


def test_uberAgent80_in_expression(uberAgent80_backend: uberagent):
    assert uberAgent80_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """)
    ) == ['fieldA == "valueA" or fieldA == "valueB" or istartswith(fieldA, "valueC")']


def test_uberAgent_cidr_query(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)
    ) == ['istartswith(field, "192.168.")']


def test_uberAgent75_cidr_query(uberAgent75_backend: uberagent):
    assert uberAgent75_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)
    ) == ['field like r"192.168.%"']


def test_uberAgent80_cidr_query(uberAgent80_backend: uberagent):
    assert uberAgent80_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)
    ) == ['istartswith(field, "192.168.")']


def test_uberAgent_null_query(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field: null
                condition: sel
        """)
    ) == ['isnull(field)']


def test_uberAgent_not_null_query(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field: null
                condition: not sel
        """)
    ) == ['not isnull(field)']


def test_uberAgent_regex_query1(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """)
    ) == ['fieldA regex "foo.*bar" and fieldB == "foo"']


@pytest.mark.parametrize(
    ("modifiers", "prefix"),
    [
        ("i", "(?i)"),
        ("m", "(?m)"),
        ("s", "(?s)"),
        ("i|m|s", "(?ims)"),
    ],
)
def test_uberAgent_regex_flag_query(uberAgent_backend: uberagent, modifiers, prefix):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|re|{modifiers}: foo.*bar
                condition: sel
        """)
    ) == [f'field regex "{prefix}foo.*bar"']


def test_uberAgent_regex_query2(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|re: '[A-Z]'
                condition: not sel
        """)
    ) == ['not field regex "[A-Z]"']


def test_uberAgent_regex_query3(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|re: '"([^"]*)"'
                condition: not sel
        """)
    ) == ['not field regex "\\"([^\\"]*)\\""']


def test_uberAgent_wildcard_match_expression(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|endswith:
                      - 'Test*Field'
                condition: sel
        """)
    ) == ['field like r"%Test%Field"']


@pytest.mark.parametrize(
    ("modifiers", "expected"),
    [
        ("fieldref", "fieldA == fieldB"),
        ("fieldref|startswith", "istartswith(fieldA, fieldB)"),
        ("fieldref|endswith", "iendswith(fieldA, fieldB)"),
        ("fieldref|contains", "icontains(fieldA, fieldB)"),
    ],
)
def test_uberAgent_fieldref_query(uberAgent_backend: uberagent, modifiers, expected):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|{modifiers}: fieldB
                condition: sel
        """)
    ) == [expected]


def test_uberAgent_fieldref_list_query(uberAgent_backend: uberagent):
    assert uberAgent_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|fieldref:
                        - fieldB
                        - fieldC
                condition: sel
        """)
    ) == ['fieldA == fieldB or fieldA == fieldC']
