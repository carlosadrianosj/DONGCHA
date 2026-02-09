<div align="center">
  <img src="assets/icon.png" alt="DONGCHA" width="200"/>

  # DONGCHA

  **看得清 - "See Clearly" in Chinese**

  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
  [![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)

  *A comprehensive framework for detecting and deobfuscating binary obfuscation techniques*

  [Features](#features) • [Installation](#installation) • [Quick Start](#quick-start) • [Documentation](#documentation) • [Architecture](#architecture)
</div>

---

## Overview

DONGCHA is a powerful binary analysis framework designed to identify and remove obfuscation techniques commonly found in protected binaries. With support for multiple backends and a rich set of deobfuscation helpers, DONGCHA enables security researchers and reverse engineers to quickly analyze and simplify complex obfuscated code.

## Features

### 🔍 Detection Capabilities

DONGCHA can detect **10 different obfuscation techniques**:

| Technique | Description |
|-----------|-------------|
| **Control Flow Flattening (CFF)** | Identifies flattened control flow patterns |
| **Bogus Control Flow (BCF)** | Detects fake control flow branches |
| **Opaque Predicates** | Finds always-true/false conditions |
| **Dead Code** | Locates unreachable code blocks |
| **MBA Expressions** | Detects Mixed Boolean-Arithmetic obfuscation |
| **String Encryption** | Identifies encrypted string patterns |
| **Anti-Debug/Anti-Analysis** | Finds anti-debugging techniques |
| **Virtualization** | Detects code virtualization |
| **Instruction Substitution** | Identifies instruction replacement patterns |
| **Function Inlining/Outlining** | Finds inlined or outlined functions |

### 🛠️ Deobfuscation Helpers (IDALib)

Pre-built functions for binary modification and analysis:

- **Patching**: NOP instructions, patch branches, assemble code
- **Analysis**: Find dispatcher blocks, classify real/fake blocks, reachability analysis
- **CFF Removal**: State analysis, control flow reconstruction
- **BCF Removal**: Find guards, remove opaque predicates
- **MBA Simplification**: GAMBA++ integration for expression simplification
- **String Deobfuscation**: XOR chain analysis and decryption

### 🔧 Supported Backends

| Backend | Status | Features |
|---------|--------|----------|
| **Radare2** | ✅ Fully Implemented | Headless analysis, scripting support |
| **IDA Pro** | ✅ Fully Implemented | IDALib/IDAPython, advanced deobfuscation |
| **Ghidra** | 🚧 Placeholder | Planned for future release |

### 📄 Output Formats

- **JSON**: Structured data for automation
- **Markdown**: Human-readable reports
- **HTML**: Interactive web reports
- **SARIF**: Static Analysis Results Interchange Format
- **Bundle (ZIP)**: Complete analysis package

## Installation

### Using pip

```bash
pip install -r requirements.txt
pip install -e .
```

### Using Docker

```bash
# Build the image
docker build -t dongcha:latest .

# Run analysis
docker run --rm -v $(pwd):/app dongcha detect /app/binary.so
```

## Quick Start

### Detection via CLI

```bash
# Detect all obfuscation techniques
dongcha detect binary.so --output report.json

# Detect specific techniques
dongcha detect binary.so --techniques cff --techniques mba

# Use a predefined profile
dongcha detect app.so --profile mobile
```

### Detection via Python API

```python
from dongcha.core.engine import AnalysisEngine

# Initialize engine
engine = AnalysisEngine(
    backend_name='radare2',
    binary_path='binary.so'
)

# Run analysis
report = engine.analyze()
report.print_summary()
```

### Deobfuscation with IDALib

```python
import idapro
from dongcha.backends.ida import IDABackend
from dongcha.deobfuscation import (
    find_dispatcher_block,
    classify_blocks,
    nop_range,
    remove_cff,
    simplify_mba
)

# Open IDA database
idapro.open_database("binary.i64", False)

# Initialize backend
backend = IDABackend()

# Detect obfuscation
# ... run detection ...

# Deobfuscate using helpers
dispatcher = find_dispatcher_block(func_addr)
real, fake = classify_blocks(func_addr, dispatcher)

# Remove fake blocks
for block in fake:
    nop_range(block.start, block.end)

# Or use high-level function
remove_cff(func_addr, arch="arm64")

idapro.close_database()
```

## Documentation

- **[Deobfuscation Guide](docs/deobfuscation_guide.md)** - Complete guide for detection and deobfuscation
- **[How to Use](docs/how_to_use_this_framework.md)** - Framework usage guide
- **[Docker Usage](docs/DOCKER.md)** - Docker instructions and best practices

## Architecture

```
dongcha/
├── backends/          # Analysis backends (radare2, ida, ghidra)
├── core/              # Engine, models, configuration
├── techniques/        # Detection plugins for each technique
├── deobfuscation/     # Deobfuscation helpers (IDALib)
├── reporting/         # Report generators (JSON, HTML, SARIF)
└── cli/               # Command-line interface
```

## GAMBA++ Integration

DONGCHA integrates seamlessly with [GAMBA++](https://github.com/username/GAMBAplusplus) for advanced MBA (Mixed Boolean-Arithmetic) expression simplification.

**Configuration:**
- Set `GAMBA_PATH` environment variable, or
- Place GAMBA++ at `../GAMBAplusplus` (default)

## Contributing

Contributions are welcome! Please feel free to submit issues, fork the repository, and create pull requests.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

Special thanks to:
- The Radare2 team for their excellent reverse engineering framework
- Hex-Rays for IDA Pro and IDAPython
- The GAMBA++ project for MBA simplification capabilities

---

<div align="center">
  Made with ❤️ for the reverse engineering community
</div>
