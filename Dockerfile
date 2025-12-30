FROM ubuntu:22.04

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive

# Install system dependencies
RUN apt-get update && apt-get install -y \
    python3.11 \
    python3.11-dev \
    python3-pip \
    build-essential \
    git \
    curl \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Install Radare2 from source
# Build and install explicitly
RUN git clone --depth 1 https://github.com/radareorg/radare2.git /tmp/radare2 && \
    cd /tmp/radare2 && \
    ./configure --prefix=/usr/local && \
    make -j$(nproc) && \
    make install && \
    cd / && \
    rm -rf /tmp/radare2 && \
    ldconfig

# Verify installation
RUN r2 -v 2>&1 | head -1

# Create symlink for python
RUN ln -s /usr/bin/python3.11 /usr/bin/python

# Set Python 3.11 as default
RUN update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.11 1

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY . .

# Install DONGCHA in development mode
RUN pip install -e .

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DONGCHA_CACHE_DIR=/app/.cache
ENV PATH="/usr/local/bin:$PATH"

# Create cache directory
RUN mkdir -p /app/.cache

# Default command (show help)
# Note: Use python -m dongcha.cli.main or dongcha command
CMD ["python", "-m", "dongcha.cli.main", "--help"]

