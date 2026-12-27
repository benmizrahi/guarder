# Demo backend protected by Guarder: the "Acme Vault" site, a deliberately
# naive app (scripted assistant, simulated SQL and file access, fake data).
# Python standard library only; no third-party packages.
FROM python:3.12-slim

RUN useradd --system --uid 10001 --no-create-home vault

WORKDIR /app
COPY server.py ./
COPY static ./static

# Make the files readable by the non-root user regardless of the modes they
# had in the build context.
RUN chmod -R a+rX /app

USER vault

ENV HOST=0.0.0.0 \
    PORT=8080 \
    PYTHONUNBUFFERED=1

EXPOSE 8080

CMD ["python", "server.py"]
