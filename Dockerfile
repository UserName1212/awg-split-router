FROM amnezia-awg2:latest AS awg_bin

FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apk add --no-cache \
    iproute2 \
    iptables \
    nftables \
    procps \
    ca-certificates \
    curl \
    bash

COPY --from=awg_bin /usr/bin/amneziawg-go /usr/bin/awg /usr/bin/awg-quick /usr/bin/

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/

CMD ["python", "-m", "src.main"]
