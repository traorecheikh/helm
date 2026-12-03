# Black-box contract suite runner: Debian 12 (the agent's target), Python for the suite,
# real nftables (the container's own network namespace, NET_ADMIN) and nothing else: every other host tool is a
# PATH shim written by the suite.
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-cryptography python3-pytest python3-jsonschema \
      nftables sqlite3 tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /src
