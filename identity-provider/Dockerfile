FROM rust:1.91 AS builder

RUN apt-get update && apt-get install -y \
    build-essential \
    pkg-config \
    libssl-dev \
    musl-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY identity-provider/Cargo.toml identity-provider/.env ./

COPY ./crypto-lib ../crypto-lib

COPY identity-provider/entity ./entity

COPY identity-provider/migration ./migration

COPY identity-provider/src ./src

RUN case "$(uname -m)" in \
        x86_64) rust_target="x86_64-unknown-linux-musl" ;; \
        aarch64) rust_target="aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported build architecture: $(uname -m)" >&2; exit 1 ;; \
    esac \
    && rustup target add "$rust_target" \
    && cargo build --release --target "$rust_target" \
    && cp "/app/target/$rust_target/release/uppit-idp" /app/uppit-idp

FROM debian:bullseye-slim

RUN apt-get update && apt-get install -y \
    libssl1.1 \
    libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/uppit-idp /usr/local/bin/uppit-idp
COPY --from=builder /app/.env /app/.env

RUN chmod +x /usr/local/bin/uppit-idp

CMD ["uppit-idp"]
