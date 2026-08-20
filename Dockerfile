# TrustCheck - Dockerfile (FastAPI Backend)
FROM python:3.11-slim

# Çalışma dizini
WORKDIR /app

# Bağımlılıkları kopyala ve yükle
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Backend kodlarını kopyala
COPY backend/ .

# Port
EXPOSE 8000

# Uygulamayı çalıştır
CMD ["python", "main.py"]
