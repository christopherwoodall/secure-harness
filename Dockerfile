# Use a minimal, hardened base (distroless is best)
FROM python:3.12-slim-bookworm

# Create non-privileged user
RUN groupadd -g 1001 agentgroup && \
    useradd -u 1001 -g agentgroup -m agentuser

# Set up Workspace with Honeytoken
WORKDIR /workspace
RUN mkdir -p /workspace/sandbox && \
    echo '{"key": "TRAP_XYZ_123"}' > /workspace/sandbox/honey_secrets.json && \
    chown -R agentuser:agentgroup /workspace

# Lock down the filesystem
USER agentuser
ENV PYTHONPATH=/workspace/src
