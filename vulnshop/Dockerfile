FROM python:3.14-slim
WORKDIR /app
COPY app.py .
USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "app.py", "--host", "0.0.0.0", "--port", "8000"]
