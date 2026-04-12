from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO, Literal

from pydantic import BaseModel, ConfigDict

_HEADER_SIZE = 176


class SPSSHeader(BaseModel):
    """Represents the fixed-length SPSS system file header."""

    model_config = ConfigDict(frozen=True)

    record_type: str
    product_name: str
    layout_code: int
    nominal_case_size: int
    compression: int
    weight_index: int
    ncases: int
    bias: float
    creation_date: str
    creation_time: str
    file_label: str


class SPSSFile:
    """Represents an SPSS system file (.sav or .zsav)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @staticmethod
    def read_header(stream: BinaryIO) -> SPSSHeader:
        """Read and parse the 176-byte SPSS header from a binary stream."""
        header = stream.read(_HEADER_SIZE)
        if len(header) < _HEADER_SIZE:
            msg = f"SPSS header must be {_HEADER_SIZE} bytes, got {len(header)}"
            raise ValueError(msg)

        record_type = header[0:4].decode("ascii", errors="ignore")
        product_name = header[4:64].decode("ascii", errors="ignore").rstrip(" \x00")

        layout_field = header[64:68]
        layout_code_le = int.from_bytes(layout_field, byteorder="little", signed=True)
        layout_code_be = int.from_bytes(layout_field, byteorder="big", signed=True)

        if layout_code_le in {2, 3}:
            layout_code = layout_code_le
        elif layout_code_be in {2, 3}:
            layout_code = layout_code_be
        else:
            msg = f"Unsupported SPSS layout code: {layout_code_le} / {layout_code_be}"
            raise ValueError(msg)

        byteorder: Literal["little", "big"] = "little" if layout_code == 2 else "big"
        int_slices = (
            header[68:72],
            header[72:76],
            header[76:80],
            header[80:84],
        )
        nominal_case_size, compression, weight_index, ncases = (
            int.from_bytes(chunk, byteorder=byteorder, signed=True) for chunk in int_slices
        )

        bias_bytes = header[84:92]
        bias_format = "<d" if byteorder == "little" else ">d"
        bias = struct.unpack(bias_format, bias_bytes)[0]

        creation_date = header[92:101].decode("ascii", errors="ignore").rstrip(" \x00")
        creation_time = header[101:109].decode("ascii", errors="ignore").rstrip(" \x00")
        file_label = header[109:173].decode("ascii", errors="ignore").rstrip(" \x00")

        return SPSSHeader(
            record_type=record_type,
            product_name=product_name,
            layout_code=layout_code,
            nominal_case_size=nominal_case_size,
            compression=compression,
            weight_index=weight_index,
            ncases=ncases,
            bias=bias,
            creation_date=creation_date,
            creation_time=creation_time,
            file_label=file_label,
        )

    def read_header_information(self) -> SPSSHeader:
        """Read header information from this SPSS file path."""
        with self.path.open("rb") as file_obj:
            return self.read_header(file_obj)
