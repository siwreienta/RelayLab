FROM python:3.12.8-slim
WORKDIR /app
COPY . /bundle
RUN python -c "from pathlib import Path; import shutil; p=Path('/bundle'); a=p/'relaylab.pyz'; a=a if a.exists() else p/'dist/relaylab.pyz'; shutil.copy2(a, '/app/relaylab.pyz')" \
    && rm -rf /bundle
ENTRYPOINT ["python", "/app/relaylab.pyz"]
CMD ["--profile", "allocate", "--output", "/reports/smoke.json"]
