# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY migration ./migration
COPY src ./src

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin locotery-cli \
    && install -D target/release/locotery-cli /out/locotery-cli

FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="Locotery" \
      org.opencontainers.image.description="AWS Organization inventory, log analytics, security and cost portal" \
      org.opencontainers.image.source="https://github.com/locotery/locotery"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin locotery

WORKDIR /app
COPY --from=build /out/locotery-cli /usr/local/bin/locotery-cli
COPY assets ./assets
COPY config ./config

ENV LOCO_ENV=production
USER 10001
EXPOSE 5150

# Web server: `start`. Queue worker: `start --worker`. Recurring jobs: `scheduler`.
ENTRYPOINT ["locotery-cli"]
CMD ["start"]
