FROM zricethezav/gitleaks:v8.24.3 AS secrets
FROM python:3.12-slim
RUN pip install --no-cache-dir semgrep==1.125.0
RUN pip install --no-cache-dir setuptools==80.9.0
ENV HOME=/tmp SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
COPY rules.yml /app/rules.yml
COPY --from=secrets /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY worker.py /app/worker.py
USER 65532:65532
ENTRYPOINT ["python", "-I", "-B", "/app/worker.py"]
