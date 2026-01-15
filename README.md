# DONGCHA

DONGCHA ("see clearly" in Chinese) is a framework for detecting and deobfuscating obfuscation techniques in binary files.

## Features

### Detection (10 Techniques)

- Control Flow Flattening (CFF)
- Bogus Control Flow (BCF)
- Opaque Predicates
- Dead Code
- MBA Expressions
- String Encryption
- Anti-Debug/Anti-Analysis
- Virtualization
- Instruction Substitution
- Function Inlining/Outlining

### Deobfuscation Helpers (IDALib)

Pre-built functions for binary modification:

- **Patching**: NOP instructions, patch branches, assemble code
- **Analysis**: Find dispatcher blocks, classify real/fake blocks, reachability
- **CFF Removal**: State analysis, control flow reconstruction
- **BCF Removal**: Find guards, remove opaque predicates
- **MBA Simplification**: GAMBA++ integration
- **String Deobfuscation**: XOR chain analysis and simplification

### Backends

- **Radare2**: Fully implemented (headless)
- **IDA Pro**: Fully implemented (IDALib/IDAPython)
- **Ghidra**: Placeholder

### Output Formats

JSON, Markdown, HTML, SARIF, Bundle (ZIP)

## Installation

```bash
pip install -r requirements.txt
pip install -e .
```

Or with Docker:

```bash
docker build -t dongcha:latest .
docker run --rm -v $(pwd):/app dongcha detect /app/binary.so
```

## Quick Start

### Detection (CLI)

```bash
# Detect all techniques
dongcha detect binary.so --output report.json

# Specific techniques
dongcha detect binary.so --techniques cff --techniques mba

# With profile
dongcha detect app.so --profile mobile
```

### Detection (Python)

```python
from dongcha.core.engine import AnalysisEngine

engine = AnalysisEngine(
    backend_name='radare2',
    binary_path='binary.so'
)
report = engine.analyze()
report.print_summary()
```

### Deobfuscation (IDALib)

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

# Open database
idapro.open_database("binary.i64", False)

# Detect
backend = IDABackend()
# ... run detection ...

# Deobfuscate using helpers
dispatcher = find_dispatcher_block(func_addr)
real, fake = classify_blocks(func_addr, dispatcher)

for block in fake:
    nop_range(block.start, block.end)

# Or use high-level function
remove_cff(func_addr, arch="arm64")

idapro.close_database()
```

## Documentation

- [Deobfuscation Guide](docs/deobfuscation_guide.md) - Complete guide for detection and deobfuscation
- [How to Use](docs/how_to_use_this_framework.md) - Framework usage guide
- [Docker Usage](docs/DOCKER.md) - Docker instructions

## Architecture

```
dongcha/
    backends/       # Analysis backends (radare2, ida, ghidra)
    core/           # Engine, models, config
    techniques/     # Detection plugins
    deobfuscation/  # Deobfuscation helpers (IDALib)
    reporting/      # Report generators
    cli/            # Command-line interface
```

## GAMBA++ Integration

DONGCHA integrates with GAMBA++ for MBA simplification. Set `GAMBA_PATH` or place GAMBA++ at `../GAMBAplusplus`.

## License

MIT License
