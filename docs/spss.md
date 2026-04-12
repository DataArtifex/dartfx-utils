
# SPSS Format

## SPSS .sav File Header Structure

The SPSS .sav file header is **176 bytes** total. Here's how to extract the key information:

### 1. **Signature/Magic Number (Bytes 0-3)**

The first 4 bytes contain the record type code that identifies the file:

| Encoding | Uncompressed/Bytecode | ZLIB Compressed |
|----------|----------------------|-----------------|
| **ASCII** | `$FL2` (hex: `24 46 4C 32`) | `$FL3` (hex: `24 46 4C 33`) |
| **EBCDIC** | `5B C6 D3 F2` | Not observed |

**Note**: `$FL3` indicates a .zsav file (ZLIB compressed, introduced in SPSS 21.0)

### 2. **Product Name & Version (Bytes 4-63)**

The next 60 bytes contain the product identification string:
- **Always begins with**: `@(#) SPSS DATA FILE`
- **Contains**: SPSS version and operating system
- **Padding**: Filled with spaces (hex `20`) to reach 60 bytes

**Examples**:
- `@(#) SPSS DATA FILE MS Windows 17.0.0`
- `@(#) IBM SPSS STATISTICS DATA FILE MS Windows 19.0.1`
- `@(#) GNU pspp 0.1.4 - sparc-sun-solaris2.5.2`

### 3. **Complete Header Layout**

```
Offset  Size  Field              Description
------  ----  -----------------  ------------------------------------
0       4     rec_type           Magic number ($FL2 or $FL3)
4       60    prod_name          Product/version string
64      4     layout_code        Endianness indicator (2=normal, 3=rare)
68      4     nominal_case_size  Data elements per case
72      4     compression        0=none, 1=bytecode, 2=ZLIB
76      4     weight_index       Weighting variable index (+1) or 0
80      4     ncases             Number of cases (-1 if unknown)
84      8     bias               Compression bias (usually 100.0)
92      9     creation_date      'dd mmm yy' format
101     8     creation_time      'hh:mm:ss' format
109     64    file_label         User-defined label
173     3     padding            Ignored (zeros)
```

## Code Example (Python)

```python
import struct

def read_sav_header(filepath):
    with open(filepath, 'rb') as f:
        # Read first 176 bytes (header)
        header = f.read(176)
        
        # Extract signature (bytes 0-3)
        signature = header[0:4]
        print(f"Signature: {signature}")
        print(f"Signature (hex): {signature.hex()}")
        
        # Extract product name/version (bytes 4-63)
        prod_name = header[4:64].decode('ascii', errors='ignore').strip()
        print(f"Product: {prod_name}")
        
        # Extract compression type (bytes 72-75)
        compression = struct.unpack('<i', header[72:76])[0]
        compression_types = {0: 'None', 1: 'Bytecode', 2: 'ZLIB'}
        print(f"Compression: {compression_types.get(compression, 'Unknown')}")
        
        # Extract creation date/time
        creation_date = header[92:101].decode('ascii', errors='ignore').strip()
        creation_time = header[101:109].decode('ascii', errors='ignore').strip()
        print(f"Created: {creation_date} {creation_time}")
        
        # Extract file label
        file_label = header[109:173].decode('ascii', errors='ignore').strip()
        print(f"Label: {file_label}")

# Usage
read_sav_header('your_file.sav')
```

## Key Points for Extraction

1. **Character Encoding**: The signature bytes use the file's character encoding (ASCII or EBCDIC). Check the hex values to determine encoding.

2. **Endianness**: Use the `layout_code` field (bytes 64-67) to determine integer endianness for parsing subsequent fields.

3. **Version Detection**: Parse the `prod_name` string to extract version numbers (e.g., "17.0.0", "19.0.1")

4. **Compression**: The `compression` field and signature together tell you if data is compressed:
   - `$FL2` + compression=0: Uncompressed
   - `$FL2` + compression=1: Bytecode compressed
   - `$FL3` + compression=2: ZLIB compressed (.zsav)

## Additional Resources

For complete format specification, refer to the **GNU PSPP Developers Guide Appendix B** (unofficial but comprehensive documentation): https://www.gnu.org/software/pspp/pspp-dev/html_node/System-File-Format.html

This is the most authoritative public documentation available since IBM doesn't officially publish the .sav format specification.