FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/reev \
    GHIDRA_HOME=/opt/ghidra \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    JAVA_HOME=/opt/java \
    PATH=/opt/java/bin:/opt/ghidra/support:/opt/reev:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils file yara python3 python3-pip \
        upx-ucl unzip p7zip-full xz-utils gzip bzip2 tar \
        ca-certificates curl coreutils procps \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages \
        capstone pefile yara-python pyelftools

RUN mkdir -p /opt/java \
    && curl -fsSL --retry 3 -o /tmp/jdk.tar.gz \
       "https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse" \
    && tar -xzf /tmp/jdk.tar.gz -C /opt/java --strip-components=1 \
    && rm /tmp/jdk.tar.gz \
    && /opt/java/bin/java -version

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
RUN curl -fsSL --retry 3 -o /tmp/ghidra.zip "$GHIDRA_URL" \
    && mkdir -p /opt/ghidra_dl \
    && unzip -q /tmp/ghidra.zip -d /opt/ghidra_dl \
    && mv /opt/ghidra_dl/ghidra_* /opt/ghidra \
    && rmdir /opt/ghidra_dl \
    && rm /tmp/ghidra.zip \
    && test -x /opt/ghidra/support/analyzeHeadless

COPY reev/__init__.py /opt/reev/reev/__init__.py
COPY reev/runner /opt/reev/reev/runner

RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin reev \
    && chmod -R a+rX /opt/reev /opt/ghidra /opt/java

USER reev
WORKDIR /tmp
ENTRYPOINT ["python3", "-m", "reev.runner.runner"]
