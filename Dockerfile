# Stage 1 — build the Zig binaries
FROM debian:bookworm-slim AS builder

ARG ZIG_VERSION=0.15.2
# TARGETARCH is injected by Docker buildx (amd64 | arm64).
# Zig uses x86_64 / aarch64 — map between the two.
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl xz-utils ca-certificates libssl-dev build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install Rust stable (needed by build.zig to build apex-predicate-ffi).
# --profile minimal skips docs/clippy/rust-analyzer to keep the layer lean.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --default-toolchain stable --profile minimal \
    && /root/.cargo/bin/rustup show
ENV PATH="/root/.cargo/bin:${PATH}"
# rust-lld does not search Debian's multiarch paths (/usr/lib/*-linux-gnu/).
# Pointing cargo at gcc means it uses the system linker, which does.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=gcc

# Download and install the Zig toolchain for the target architecture.
RUN case "$TARGETARCH" in \
      amd64) ZIG_ARCH=x86_64 ;; \
      arm64) ZIG_ARCH=aarch64 ;; \
      *)     echo "unsupported TARGETARCH: $TARGETARCH" && exit 1 ;; \
    esac \
    && curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz" \
         -o /tmp/zig.tar.xz \
    && tar -xf /tmp/zig.tar.xz -C /usr/local \
    && ln -s /usr/local/zig-${ZIG_ARCH}-linux-${ZIG_VERSION}/zig /usr/local/bin/zig \
    && rm /tmp/zig.tar.xz

WORKDIR /src

# Copy manifest first so the fetch layer is cached independently of source changes.
COPY build.zig build.zig.zon ./

# Fetch all declared dependencies into ~/.cache/zig/p/.
# Zig resumes from already-downloaded packages on retry, so network blips are recoverable.
RUN for i in 1 2 3 4 5; do \
      zig build --fetch -Dwith-ghostty=false && break; \
      [ "$i" -eq 5 ] && exit 1; \
      echo "fetch attempt $i/5 failed — retrying in 20s"; \
      sleep 20; \
    done

# Copy the rest of the source and compile.  No internet access needed.
COPY . .

RUN zig build -Doptimize=ReleaseSafe -Dcpu=baseline -Dwith-ghostty=false

# Stage 2 — minimal runtime image
# debian:bookworm-slim provides glibc, libstdc++, and ca-certificates.
# Swap for scratch + musl target if you need a fully static image.
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

# Bind to all interfaces so -p 8765:8765 port-forwarding reaches the gateway.
# Override with -e VAR_HOST=127.0.0.1 to restrict to loopback.
ENV VAR_HOST=0.0.0.0

# Copy both runtimes so the image can serve either entry point.
COPY --from=builder /src/zig-out/bin/VAR         /usr/local/bin/VAR
COPY --from=builder /src/zig-out/bin/VAR-gateway /usr/local/bin/VAR-gateway

# The gateway is the recommended entry point for new integrations.
# Override with --entrypoint /usr/local/bin/VAR for the vsock line protocol.
ENTRYPOINT ["/usr/local/bin/VAR-gateway"]
