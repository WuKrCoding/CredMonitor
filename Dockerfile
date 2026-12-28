FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/credmonitor.db HOST=0.0.0.0 PORT=5000
WORKDIR /app
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m pip check \
    && groupadd --gid 10001 monitor \
    && useradd --system --uid 10001 --gid monitor --no-create-home monitor \
    && install -d -m 0750 -o monitor -g monitor /data

COPY app.py certificates.py database.py monitor.py targets.py ./
COPY templates/ templates/
COPY static/ static/
USER monitor
EXPOSE 5000
CMD ["python", "app.py"]
