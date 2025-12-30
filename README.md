# DONGCHA

**DONGCHA** ("see clearly" in Chinese) is a comprehensive framework for detecting and deobfuscating obfuscation techniques in binary files.

## Project Origin

DONGCHA was born from extensive reverse engineering work on overseas and Chinese software, where large-scale automation was necessary. During countless hours of analyzing obfuscated binaries, the need arose to systematize and automate the detection and deobfuscation processes. The framework emerged as a solution to handle multiple binaries and techniques efficiently, transforming ad-hoc analysis scripts into a professional, reusable tool.

## What is DONGCHA?

DONGCHA is a modular framework that provides:

- **Automated Detection**: Identify obfuscation techniques in binaries
- **Evidence-Based Analysis**: Score and confidence metrics for each detection
- **Deobfuscation Support**: Transform or annotate obfuscated code
- **Multiple Backends**: Works with Radare2 (implemented), IDA Pro, and Ghidra (planned)
- **Headless Operation**: Full CLI support for automation and CI/CD
- **Plugin Support**: Interactive plugins for IDA Pro and Ghidra (planned)

## Features

### Supported Obfuscation Techniques

- **Control Flow Flattening (CFF)**: Detects state machine-based control flow obfuscation
- **Bogus Control Flow (BCF)**: Identifies fake basic blocks and opaque predicates
- **Opaque Predicates**: Detects always-true/false branch conditions
- **Dead Code**: Finds unreachable code blocks
- **MBA Expressions**: Detects Mixed Boolean-Arithmetic obfuscation
- **String Encryption**: Identifies encrypted string usage patterns
- **Anti-Debug/Anti-Analysis**: Detects debugging and analysis countermeasures
- **Virtualization**: Identifies VM-based obfuscation (detection only)
- **Instruction Substitution**: Detects instruction-level obfuscation
- **Function Inlining/Outlining**: Identifies function structure manipulation

### Backends

- **Radare2** ✅: Fully implemented, headless operation via r2pipe
- **IDA Pro** ⏳: Placeholder for headless (IDALib) and plugin (IDAPython)
- **Ghidra** ⏳: Placeholder for headless and plugin implementations

### Output Formats

- **JSON**: Machine-readable structured output
- **Markdown**: Human-readable text reports
- **HTML**: Visual reports with formatting
- **SARIF**: For CI/CD pipeline integration (GitHub Security, etc.)
- **Bundle**: ZIP archive with reports and artifacts

## Installation

### Requirements

- Python 3.8+
- Radare2 (for Radare2 backend)
- (Optional) IDA Pro or Ghidra for future backends

### Install DONGCHA

#### Option 1: Direct Installation

```bash
pip install -r requirements.txt
pip install -e .
```

#### Option 2: Docker (Recommended)

The easiest way to use DONGCHA is via Docker, which includes all dependencies:

```bash
# Build Docker image
docker build -t dongcha:latest .

# Run analysis
docker run --rm -v $(pwd):/app dongcha:latest detect binary.so --output report.json

# Or use docker-compose
docker-compose run dongcha detect binary.so --output report.json
```

**Docker Benefits:**
- No need to install Radare2 manually
- Consistent environment across systems
- Isolated from host system
- Easy CI/CD integration

### Testing Installation

After installation, test with the included test binary:

```bash
# Build test binary
cd test
make
cd ..

# Run test
bash test/test_dongcha.sh
```

Or using Docker (recommended):

```bash
# Build and run test
docker build -f test/Dockerfile.test -t dongcha-test .
docker run --rm dongcha-test
```

The test will:
1. Build a test binary with obfuscation patterns (CFF-like, MBA, opaque predicates, string encryption)
2. Run DONGCHA analysis
3. Generate and display results

**Expected output:** The test should detect at least one technique (e.g., FUNCTION_INLINE) and generate a JSON report.

## Quick Start

### Headless Analysis (Radare2)

```bash
# Basic detection
dongcha detect binary.so --output report.json

# With specific profile
dongcha detect app.so --profile mobile --output android_report.json

# Specific techniques
dongcha detect binary.exe --techniques cff --techniques mba

# Generate SARIF for CI/CD
dongcha detect binary.so --format sarif --output security_scan.sarif
```

### Python API

```python
from dongcha.core.engine import AnalysisEngine
from dongcha.reporting import get_reporter

# Create engine
engine = AnalysisEngine(
    backend_name='radare2',
    binary_path='binary.so',
    profile='default'
)

# Run analysis
report = engine.analyze()

# Generate report
reporter = get_reporter('markdown')
reporter.generate(report, 'report.md')

# Print summary
report.print_summary()
```

### IDA Pro Plugin (Planned)

```python
# In IDA Python console
from dongcha.integrations.plugins.ida_plugin import DONGCHAPlugin

plugin = DONGCHAPlugin()
plugin.run(0)  # Run analysis on current binary
```

### Ghidra Plugin (Planned)

The Ghidra plugin will provide menu integration and UI for running DONGCHA analysis directly in Ghidra.

## Usage Examples

### Detect All Techniques

```bash
dongcha detect malware.exe --output full_analysis.json
```

### Analyze Specific Function

```bash
dongcha detect binary.so --function 0x401000 --output func_report.json
```

### Batch Processing

```bash
dongcha batch malware_samples/ --workers 8 --output batch_results/
```

### Update GAMBA++

```bash
dongcha update-gamba
```

## Architecture

DONGCHA follows a modular plugin architecture:

```
dongcha/
├── core/           # Core framework (engine, models, config, registry)
├── backends/       # Analysis backends (radare2, ida, ghidra)
├── techniques/     # Obfuscation technique plugins
├── features/       # Feature extraction system
├── reporting/      # Report generators
├── integrations/   # External tool integrations (GAMBA++)
└── cli/            # Command-line interface
```

### Key Design Principles

1. **Modular Architecture**: Everything is a plugin (techniques, backends, reporters)
2. **Evidence-Based**: Detection returns evidence with scores, not just true/false
3. **Backend Abstraction**: Strict interface contract allows backend swapping
4. **Headless-First**: CLI is primary interface, plugins are secondary

## Configuration Profiles

DONGCHA supports configuration profiles for different use cases:

- **default**: General-purpose settings
- **mobile**: Optimized for Android/iOS binaries
- **windows**: Windows-specific malware analysis
- **iot**: IoT device binaries

Use profiles with:

```bash
dongcha detect binary.so --profile mobile
```

## GAMBA++ Integration

DONGCHA integrates with [GAMBA++](https://github.com/yourusername/GAMBAplusplus) for MBA expression simplification. The framework automatically detects GAMBA++ installation and can check for updates:

```bash
dongcha update-gamba
```

## Contributing

Contributions are welcome! Please see `docs/contributing.md` for guidelines.

### Adding a New Technique

1. Create a new directory in `dongcha/techniques/`
2. Implement `ObfuscationTechnique` interface
3. Register in the registry

See `examples/custom_technique.py` for a template.

## Documentation

- [Getting Started](docs/getting_started.md)
- [API Reference](docs/api_reference.md)
- [Technique Documentation](docs/techniques/)
- [Tutorials](docs/tutorials/)

## License

MIT License - see LICENSE file for details.

## Acknowledgments

- Radare2 project for the excellent reverse engineering framework
- GAMBA++ for MBA simplification capabilities
- The reverse engineering community for inspiration and feedback

## Docker Usage

### Quick Start with Docker

```bash
# Build image
docker build -t dongcha:latest .

# Analyze a binary
docker run --rm -v $(pwd):/app dongcha:latest detect /app/binary.so --output /app/report.json

# Batch processing
docker run --rm -v $(pwd):/app dongcha:latest batch /app/samples/ --output /app/results/
```

### Docker Compose

```bash
# Edit docker-compose.yml to set your binary path, then:
docker-compose run dongcha

# Or override command
docker-compose run dongcha detect /app/your_binary --output /app/report.json
```

### Testing with Docker

A test binary with obfuscation patterns is included:

```bash
# Build and test
docker build -f test/Dockerfile.test -t dongcha-test .
docker run --rm dongcha-test
```

This will:
1. Build a test binary with obfuscation patterns (CFF-like, MBA, opaque predicates, string encryption)
2. Run DONGCHA analysis on it
3. Generate and display results

## Roadmap

- [ ] Complete IDA Pro backend and plugin
- [ ] Complete Ghidra backend and plugin
- [ ] Enhanced deobfuscation capabilities
- [ ] Machine learning-based detection (future)
- [ ] Web UI for analysis visualization (future)
