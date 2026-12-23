from pathlib import Path

import pytest

from dartfx.utils import xml as ET


def test_fromstring_returns_element_instance() -> None:
    root = ET.fromstring("<root><child>hello</child></root>")
    assert isinstance(root, ET.Element)
    assert root.tag == "root"
    child = root.find("child")
    assert child is not None
    assert child.text == "hello"


def test_parse_and_iterparse(tmp_path: Path) -> None:
    xml_file = tmp_path / "sample.xml"
    xml_file.write_text('<root><item id="1">one</item><item id="2">two</item></root>', encoding="utf-8")

    tree = ET.parse(xml_file)
    root = tree.getroot()
    assert isinstance(root, ET.Element)
    assert len(root.findall("item")) == 2

    items = [elem.text for _event, elem in ET.iterparse(xml_file, events=("end",)) if elem.tag == "item"]
    assert items == ["one", "two"]


def test_construction_and_register_namespace() -> None:
    ns = "https://example.org/test"
    ET.register_namespace("ex", ns)
    root = ET.Element(f"{{{ns}}}Root")
    ET.SubElement(root, f"{{{ns}}}Child").text = "value"

    raw = ET.tostring(root, encoding="utf-8").decode("utf-8")
    assert "ex:Root" in raw
    assert "ex:Child" in raw
    assert "value" in raw


def test_pretty_xml_formatting_and_non_mutation() -> None:
    root = ET.Element("root")
    child = ET.SubElement(root, "child")
    child.text = "text"

    pretty = ET.pretty_xml(root, indent_str="  ", encoding="utf-8", xml_declaration=True)
    assert pretty.startswith('<?xml version="1.0" encoding="utf-8"?>\n')
    assert pretty.endswith("\n")
    assert "  <child>text</child>" in pretty

    # Caller's tree must not be mutated with indentation whitespace.
    assert root.text is None

    no_decl = ET.pretty_xml(root, xml_declaration=False)
    assert not no_decl.startswith("<?xml")
    assert "  <child>text</child>" in no_decl


def test_billion_laughs_entity_expansion_blocked() -> None:
    payload = """<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<lolz>&lol2;</lolz>"""
    with pytest.raises((ET.EntitiesForbidden, ET.XMLSecurityError)):
        ET.fromstring(payload)


def test_external_entity_blocked() -> None:
    payload = """<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<foo>&xxe;</foo>"""
    with pytest.raises(ET.XMLSecurityError):
        ET.fromstring(payload)


def test_harmless_doctype_allowed_by_default() -> None:
    payload = """<?xml version="1.0"?>
<!DOCTYPE codeBook SYSTEM "codebook.dtd">
<codeBook><docDscr/></codeBook>"""
    root = ET.fromstring(payload)
    assert root.tag == "codeBook"
    assert root.find("docDscr") is not None


def test_escape() -> None:
    assert ET.escape("a & b < c > d \"e\" 'f'") == "a &amp; b &lt; c &gt; d \"e\" 'f'"
    assert ET.escape('a "b" & c', {'"': "&quot;"}) == "a &quot;b&quot; &amp; c"
