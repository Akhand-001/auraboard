FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY index.html server.py ./

ENV HOST=0.0.0.0
ENV PORT=8080
ENV REQUIRE_MONGODB=true

EXPOSE 8080
CMD ["python3", "server.py"]
