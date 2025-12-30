#!/usr/bin/env python3
"""
Setup script for DONGCHA
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text() if readme_file.exists() else ""

setup(
    name="dongcha",
    version="1.0.0",
    description="Binary Obfuscation Analysis Framework",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="DONGCHA Contributors",
    url="https://github.com/yourusername/DONGCHA",
    packages=find_packages(exclude=["tests", "examples", "scripts"]),
    python_requires=">=3.8",
    install_requires=[
        "r2pipe>=1.0.0",
        "click>=8.0.0",
        "toml>=0.10.2",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0.0",
            "pytest-cov>=4.0.0",
            "black>=23.0.0",
            "mypy>=1.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "dongcha=dongcha.cli.main:cli",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Disassemblers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
)

