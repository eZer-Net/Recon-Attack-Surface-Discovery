FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY . /app
RUN bash ./install.sh && rm -rf /var/lib/apt/lists/*
VOLUME ["/app/Results"]
ENTRYPOINT ["/app/recon-attack-surface-discovery"]
CMD ["--help"]
