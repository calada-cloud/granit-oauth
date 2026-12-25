FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS toolchain

RUN apt-get update \
 && apt-get install -y --no-install-recommends clang libclang-dev postgresql-common \
 && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
 && apt-get install -y --no-install-recommends postgresql-server-dev-18 \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt

ENV PGRX_PG_CONFIG_PATH=/usr/lib/postgresql/18/bin/pg_config

WORKDIR /usr/local/src/granit-oauth

FROM toolchain AS sources

COPY Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml ./
COPY crates crates

FROM sources AS lint

RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=target \
    cargo clippy --locked --package granit-oauth -- -D warnings

FROM sources AS builder

RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=target \
    cargo build --release --locked --package granit-oauth \
 && cp target/release/libgranit_oauth.so /granit_oauth.so

FROM scratch AS extension

COPY --from=builder /granit_oauth.so /lib/granit_oauth.so

FROM postgres:18.7-trixie AS test

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-oauth python3 ssl-cert \
 && rm -rf /var/lib/apt/lists/*

COPY --from=extension /lib/granit_oauth.so /usr/lib/postgresql/18/lib/
COPY tests/e2e.py /tests/
