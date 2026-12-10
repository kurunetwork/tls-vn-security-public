FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY requirements.lock /app/requirements.lock
RUN pip install -r requirements.lock
COPY pyproject.toml README.md /app/
COPY backend /app/backend
COPY scanner /app/scanner
COPY rules /app/rules
COPY standards /app/standards
RUN python -m standards.fetch_sources
COPY engine /app/engine
COPY reports /app/reports
COPY dashboard /app/dashboard
COPY .streamlit /app/.streamlit
RUN pip install --no-deps . && useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000 8501
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
