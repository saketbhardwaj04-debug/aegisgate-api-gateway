FROM python:3.11-slim

WORKDIR /app

COPY . /app

EXPOSE 8080 8081 8082

CMD ["python", "run.py"]
