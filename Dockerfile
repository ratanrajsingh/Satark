FROM python:3.12-slim

WORKDIR /app

# Install tesseract-ocr so Screenshot OCR works in Linux cloud containers (Render / HF Spaces / Koyeb)
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN python -m backend.train_model

EXPOSE 7860 8000

CMD ["sh", "-c", "uvicorn backend.app:app --host 0.0.0.0 --port ${PORT:-7860}"]
