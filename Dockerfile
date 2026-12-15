# Runs poolicy's MCP server over stdio with sample data, so MCP directories
# (e.g. Glama) can start it and list its tools. For real use, see the README:
# keep the database where the agent cannot read it.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY poolicy ./poolicy
RUN pip install --no-cache-dir . \
 && useradd --create-home poolicy

USER poolicy
RUN poolicy-admin --db /home/poolicy/poolicy.db init --sample \
 && poolicy-admin --db /home/poolicy/poolicy.db open-case CASE-1 --customer CUST-9 --orders ORD-101 ORD-104 \
      --message "My sofa on ORD-104 was broken. Refund to account 1234 5678901234."

ENTRYPOINT ["poolicy-mcp", "--db", "/home/poolicy/poolicy.db", "--case", "CASE-1"]
