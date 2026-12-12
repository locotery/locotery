# syntax=docker/dockerfile:1
FROM rust:1-alpine AS chef
RUN cargo install cargo-chef --locked
WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY migration ./migration
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo chef cook --release --locked --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY migration ./migration
COPY src ./src

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin locotery-cli \
    && install -D target/release/locotery-cli /out/locotery-cli

FROM alpine:3.25

LABEL org.opencontainers.image.title="Locotery" \
      org.opencontainers.image.description="AWS Organization inventory, log analytics, security and cost portal" \
      org.opencontainers.image.source="https://github.com/locotery/locotery"

RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 locotery \
    && adduser -S -D -H -u 10001 -G locotery -h /app -s /sbin/nologin locotery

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
