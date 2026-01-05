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

### Supported Obfuscation Techniques (10/10)

All techniques provide evidence-based detection with scores and confidence metrics:

- ✅ **Control Flow Flattening (CFF)**: Detects state machine-based control flow obfuscation with dispatcher patterns
- ✅ **Bogus Control Flow (BCF)**: Identifies fake basic blocks and conditional branches based on .bss variables
- ✅ **Opaque Predicates**: Detects always-true/false branch conditions using .bss segment analysis
- ✅ **Dead Code**: Finds unreachable code blocks using BFS reachability analysis
- ✅ **MBA Expressions**: Detects Mixed Boolean-Arithmetic obfuscation with adaptive thresholds
- ✅ **String Encryption**: Identifies encrypted string usage patterns via XOR loops and entropy analysis
- ✅ **Anti-Debug/Anti-Analysis**: Detects debugging and analysis countermeasures (ptrace, timing checks, etc.)
- ✅ **Virtualization**: Identifies VM-based obfuscation via indirect jump/call patterns
- ✅ **Instruction Substitution**: Detects instruction-level obfuscation through complex sequence analysis
- ✅ **Function Inlining/Outlining**: Identifies function structure manipulation

**Current Status**: All 10 techniques are implemented and tested. The framework successfully detects 8-10 techniques in test binaries.

### Backends

- **Radare2** ✅: Fully implemented and tested
  - Headless operation via r2pipe
  - Automatic function extraction with import filtering
  - Complete CFG extraction with edge detection
  - Support for ARM64, x86, x64 architectures
  - Robust error handling and address validation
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

#### Quick Test (Recommended)

```bash
# Run full test suite (stops containers, rebuilds, tests)
cd DONGCHA
./test/full_test.sh
```

This script will:
1. Stop and remove old Docker containers
2. Remove old Docker images
3. Build test binary with multiple obfuscation patterns
4. Rebuild Docker images from scratch
5. Run debug analysis
6. Run complete DONGCHA analysis
7. Display formatted results

#### Manual Testing

```bash
# Build test binary
cd test
make
cd ..

# Run test
bash test/test_dongcha.sh
```

Or using Docker:

```bash
# Build and run test
docker build -f test/Dockerfile.test -t dongcha-test .
docker run --rm -v $(pwd)/test_binaries:/app/test_binaries dongcha-test
```

**Expected output:** The test should detect 8-10/10 techniques including CFF, OPAQUE, DEAD_CODE, STRING_ENCRYPTION, ANTI_DEBUG, VIRTUALIZATION, INSTRUCTION_SUB, FUNCTION_INLINE, MBA, and BCF.

## Quick Start

### Using Docker (Recommended)

```bash
# Build image
docker build -t dongcha:latest .

# Analyze binary
docker run --rm -v $(pwd):/app dongcha:latest detect /app/binary.so --output /app/report.json

# Run full test suite
./test/full_test.sh
```

### Headless Analysis (Radare2)

```bash
# Basic detection (all 10 techniques)
dongcha detect binary.so --output report.json

# With specific profile
dongcha detect app.so --profile mobile --output android_report.json

# Specific techniques only
dongcha detect binary.exe --techniques cff --techniques mba --output report.json

# Generate multiple formats
dongcha detect binary.so --format bundle --output analysis.zip

# Generate SARIF for CI/CD
dongcha detect binary.so --format sarif --output security_scan.sarif
```

See [How to Use This Framework](docs/how_to_use_this_framework.md) for complete usage guide.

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

DONGCHA automatically checks for GAMBA++ updates when the engine initializes. To manually update:

```bash
# Check and update if available
dongcha update-gamba

# Force update without checking
dongcha update-gamba --auto
```

The framework expects GAMBA++ at `../GAMBAplusplus` relative to DONGCHA, or you can set the `GAMBA_PATH` environment variable.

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

DONGCHA integrates with [GAMBA++](https://github.com/yourusername/GAMBAplusplus) for MBA expression simplification. The framework:

- **Auto-detects** GAMBA++ installation (looks for `../GAMBAplusplus` or `GAMBA_PATH` env var)
- **Checks for updates** automatically when the engine initializes
- **Provides update command** to pull latest version from GitHub
- **Supports both** `origin/main` and `origin/master` branches

The integration is used for MBA deobfuscation and simplification. See [How to Use This Framework](docs/how_to_use_this_framework.md) for details.

## Contributing

Contributions are welcome! Please see `docs/contributing.md` for guidelines.

### Adding a New Technique

1. Create a new directory in `dongcha/techniques/`
2. Implement `ObfuscationTechnique` interface
3. Register in the registry

See `examples/custom_technique.py` for a template.

## Documentation

- **[How to Use This Framework](docs/how_to_use_this_framework.md)** - Complete usage guide
- [Docker Usage](docs/DOCKER.md) - Detailed Docker instructions
- [Getting Started](docs/getting_started.md) - Quick start guide
- [API Reference](docs/api_reference.md) - Python API documentation
- [Technique Documentation](docs/techniques/) - Detailed technique docs
- [Tutorials](docs/tutorials/) - Step-by-step tutorials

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

## Recent Improvements

### Backend Enhancements
- ✅ **Robust function extraction**: Filters out imports and invalid functions
- ✅ **Improved CFG extraction**: Better edge detection from instructions
- ✅ **Address validation**: Handles 0x0 addresses correctly
- ✅ **ARM64 support**: Full support for ARM64 binaries

### Detection Improvements
- ✅ **Adaptive thresholds**: Techniques adjust based on function size
- ✅ **Evidence-based detection**: All techniques return scores and confidence
- ✅ **Improved heuristics**: Better pattern matching for all techniques
- ✅ **Test coverage**: Comprehensive test binary with 10 obfuscation patterns

### Integration Improvements
- ✅ **GAMBA++ auto-update**: Checks for updates on engine initialization
- ✅ **Better error handling**: Graceful degradation when tools unavailable
- ✅ **Docker optimization**: Faster builds and better caching

### Testing Infrastructure
- ✅ **Full test suite**: `./test/full_test.sh` for complete validation
- ✅ **Debug scripts**: Tools to validate backend and detector behavior
- ✅ **Test binary**: Includes patterns for all 10 techniques

## Roadmap

- [ ] Complete IDA Pro backend and plugin
- [ ] Complete Ghidra backend and plugin
- [ ] Enhanced deobfuscation capabilities
- [ ] Machine learning-based detection (future)
- [ ] Web UI for analysis visualization (future)
