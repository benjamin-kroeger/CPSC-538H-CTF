FROM debian:bullseye-slim

ARG OPENSSL_VER=1.0.1f
ARG NGINX_VER=1.5.13
ENV OPENSSL_PREFIX=/opt/openssl-${OPENSSL_VER}
ENV PATH="${OPENSSL_PREFIX}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Build deps
RUN apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl zlib1g-dev libpcre3-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build

# --- Build & install OpenSSL 1.0.1f (vulnerable) ---
RUN set -e; \
    curl -fsSL https://www.openssl.org/source/old/1.0.1/openssl-${OPENSSL_VER}.tar.gz -o openssl.tar.gz \
    || curl -fsSL https://openssl-library.org/source/old/1.0.1/openssl-${OPENSSL_VER}.tar.gz -o openssl.tar.gz; \
    tar xzf openssl.tar.gz; \
    cd openssl-${OPENSSL_VER}; \
    ./config shared --prefix="${OPENSSL_PREFIX}" --openssldir="${OPENSSL_PREFIX}/ssl" -fPIC; \
    make -j1; \
    make install_sw

# --- Build & install Nginx linked to that OpenSSL ---
RUN curl -fsSL http://nginx.org/download/nginx-${NGINX_VER}.tar.gz -o nginx.tar.gz && \
    tar xzf nginx.tar.gz && \
    cd nginx-${NGINX_VER} && \
    # Turn off -Werror and crypt-related code paths
    export CFLAGS="-O2 -Wno-error -Wno-error=implicit-fallthrough -Wno-implicit-fallthrough -DNGX_CRYPT=0 -D_GNU_SOURCE" && \
    ./configure \
      --with-http_ssl_module \
      --with-http_gzip_static_module \
      --with-pcre \
      --without-http_auth_basic_module \
      --prefix=/opt/nginx \
      --with-cc-opt="-I${OPENSSL_PREFIX}/include ${CFLAGS}" \
      --with-ld-opt="-Wl,-rpath,${OPENSSL_PREFIX}/lib -L${OPENSSL_PREFIX}/lib" && \
    # Belt-and-suspenders: scrub any -Werror left by configure
    sed -ri 's/[[:space:]]-Werror([[:space:]]|$)//g' objs/Makefile && \
    make -j"$(nproc)" && make install

# Self-signed cert (use the vulnerable openssl we just installed)
RUN mkdir -p /opt/nginx/conf/certs && \
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
      -subj "/CN=localhost" \
      -keyout /opt/nginx/conf/certs/key.pem \
      -out /opt/nginx/conf/certs/cert.pem

# Minimal site
RUN mkdir -p /opt/nginx/html
COPY html/ /opt/nginx/html/
COPY nginx.conf /opt/nginx/conf/nginx.conf

EXPOSE 443
CMD ["/opt/nginx/sbin/nginx","-g","daemon off;"]
