FROM zricethezav/gitleaks:v8.24.3 AS secrets
FROM python:3.13-alpine
COPY --from=secrets /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY worker.py /app/worker.py
USER 65532:65532
ENTRYPOINT ["python", "-I", "-B", "/app/worker.py"]
