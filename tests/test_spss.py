from __future__ import annotations

from io import BytesIO

import pytest

from dartfx.utils import SPSSFile


def _make_header() -> bytes:
    header = bytearray(176)
    header[0:4] = b"$FL2"

    product = b"@(#) SPSS DATA FILE MS Windows 17.0.0"
    header[4:64] = product.ljust(60, b" ")

    header[64:68] = (2).to_bytes(4, byteorder="little", signed=True)
    header[68:72] = (4).to_bytes(4, byteorder="little", signed=True)
    header[72:76] = (1).to_bytes(4, byteorder="little", signed=True)
    header[76:80] = (0).to_bytes(4, byteorder="little", signed=True)
    header[80:84] = (123).to_bytes(4, byteorder="little", signed=True)

    import struct

    header[84:92] = struct.pack("<d", 100.0)
    header[92:101] = b"12 APR 26"
    header[101:109] = b"14:22:10"
    header[109:173] = b"Unit test sample".ljust(64, b" ")
    header[173:176] = b"\x00\x00\x00"
    return bytes(header)


def test_read_header_information() -> None:
    stream = BytesIO(_make_header())

    header = SPSSFile.read_header(stream)

    assert header.record_type == "$FL2"
    assert header.product_name == "@(#) SPSS DATA FILE MS Windows 17.0.0"
    assert header.layout_code == 2
    assert header.nominal_case_size == 4
    assert header.compression == 1
    assert header.weight_index == 0
    assert header.ncases == 123
    assert header.bias == 100.0
    assert header.creation_date == "12 APR 26"
    assert header.creation_time == "14:22:10"
    assert header.file_label == "Unit test sample"


def test_read_header_rejects_short_stream() -> None:
    with pytest.raises(ValueError, match="SPSS header must be 176 bytes"):
        SPSSFile.read_header(BytesIO(b"short"))
