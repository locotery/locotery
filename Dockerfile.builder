# syntax=docker/dockerfile:1
FROM rust:1-alpine
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migration ./migration
COPY src ./src
RUN cargo build --release --locked --bin locotery-cli \
    && rm -rf src migration target/release/locotery-cli
