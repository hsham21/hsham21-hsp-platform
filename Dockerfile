FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p uploads static/media
EXPOSE 8000
CMD ["gunicorn","--workers","2","--threads","4","--timeout","60","--bind","0.0.0.0:8000","wsgi:application"]
