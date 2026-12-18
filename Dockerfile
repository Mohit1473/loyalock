FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOYALOCK_HOST=0.0.0.0 \
    LOYALOCK_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as an unprivileged user, not root
RUN useradd --create-home --uid 10001 lab && mkdir -p /data && chown lab:lab /data
USER lab

EXPOSE 5000 5001
CMD ["sh", "-c", "[ -f /data/freshcart.db ] || python lab.py --reset; python run.py"]
