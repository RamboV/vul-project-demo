# Intentionally misconfigured Dockerfile for Semgrep IaC/Dockerfile rule testing.

FROM ubuntu:latest

LABEL maintainer="test@example.com"

# Secret baked into an image layer
ENV DB_PASSWORD="SuperSecretP@ssw0rd!"
ENV AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Fetching and executing a remote script directly (supply-chain risk)
ADD https://example.com/install.sh /tmp/install.sh
RUN chmod +x /tmp/install.sh && /tmp/install.sh

RUN apt-get update && apt-get install -y curl python3 python3-pip
RUN pip3 install -r requirements.txt

COPY . /app
WORKDIR /app

# No non-root USER set -> container runs as root
# No HEALTHCHECK defined

EXPOSE 22
EXPOSE 0.0.0.0:5000

CMD ["python3", "app.py"]
