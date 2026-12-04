FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY app ./app
COPY migrations ./migrations
RUN pip install --no-cache-dir .
RUN addgroup --system cybersentinel \
    && adduser --system --ingroup cybersentinel --home /app --no-create-home cybersentinel \
    && chown -R cybersentinel:cybersentinel /app
USER cybersentinel
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
