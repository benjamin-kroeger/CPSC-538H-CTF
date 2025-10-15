FROM debian:bullseye-slim

ARG OPENSSL_VER=1.0.1f
ARG NGINX_VER=1.5.13
ENV OPENSSL_PREFIX=/opt/openssl-${OPENSSL_VER}
ENV PATH="${OPENSSL_PREFIX}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Build deps + Perl runtime for embedded module
RUN apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl zlib1g-dev libpcre3-dev \
      libperl-dev perl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build

# --- Build & install vulnerable OpenSSL 1.0.1f ---
RUN set -e; \
    curl -fsSL https://www.openssl.org/source/old/1.0.1/openssl-${OPENSSL_VER}.tar.gz -o openssl.tar.gz \
    || curl -fsSL https://openssl-library.org/source/old/1.0.1/openssl-${OPENSSL_VER}.tar.gz -o openssl.tar.gz; \
    tar xzf openssl.tar.gz; \
    cd openssl-${OPENSSL_VER}; \
    ./config shared --prefix="${OPENSSL_PREFIX}" --openssldir="${OPENSSL_PREFIX}/ssl" -fPIC; \
    make -j1; \
    make install_sw

# --- Build & install Nginx linked to 1.0.1f, with embedded Perl ---
RUN curl -fsSL http://nginx.org/download/nginx-${NGINX_VER}.tar.gz -o nginx.tar.gz && \
    tar xzf nginx.tar.gz && \
    cd nginx-${NGINX_VER} && \
    export CFLAGS="-O2 -Wno-error -Wno-error=implicit-fallthrough -Wno-implicit-fallthrough -DNGX_CRYPT=0 -D_GNU_SOURCE" && \
    ./configure \
      --with-http_ssl_module \
      --with-http_gzip_static_module \
      --with-http_perl_module \
      --with-pcre \
      --without-http_auth_basic_module \
      --prefix=/opt/nginx \
      --with-cc-opt="-I${OPENSSL_PREFIX}/include ${CFLAGS}" \
      --with-ld-opt="-Wl,-rpath,${OPENSSL_PREFIX}/lib -L${OPENSSL_PREFIX}/lib" && \
    sed -ri 's/[[:space:]]-Werror([[:space:]]|$)//g' objs/Makefile && \
    make -j"$(nproc)" && make install

# Self-signed cert
RUN mkdir -p /opt/nginx/conf/certs && \
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
      -subj "/CN=localhost" \
      -keyout /opt/nginx/conf/certs/key.pem \
      -out /opt/nginx/conf/certs/cert.pem

# Site + warm handler + config
RUN mkdir -p /opt/nginx/html /etc/nginx/perl
COPY html/ /opt/nginx/html/
COPY warm.pm /etc/nginx/perl/warm.pm
COPY nginx.conf /opt/nginx/conf/nginx.conf

# --- Make logs visible in `docker logs` ---
RUN mkdir -p /opt/nginx/logs && \
    ln -sf /dev/stdout /opt/nginx/logs/access.log && \
    ln -sf /dev/stderr /opt/nginx/logs/error.log

# --- Normalize nginx.pm version to satisfy Perl 5.32 ---
# Use the copy installed by Nginx (DON'T copy a stale nginx.pm yourself).
# Convert "X.Y.Z" -> numeric "X.YZZZ" and remove 'eval $VERSION' to avoid parse errors.
RUN set -e; NGPM="/opt/nginx/perl/lib/nginx.pm"; \
    if [ -f "$NGPM" ]; then \
      V="${NGINX_VER}"; MAJ=${V%%.*}; REST=${V#*.}; MIN=${REST%%.*}; PAT=${V##*.}; \
      NUM=$(printf "%d.%02d%03d" "$MAJ" "$MIN" "$PAT"); \
      sed -ri "s/^(\\s*our\\s*\\\$VERSION\\s*=\\s*)'.*';/\\1'${NUM}';/; \
               s/\\s*\\\$VERSION\\s*=\\s*eval\\s*\\\$VERSION\\s*;\\s*//" "$NGPM"; \
      # keep XS_VERSION if present; otherwise no change \
      true; \
    fi

# --- Optional: config sanity (now that nginx.pm is patched) ---
RUN /opt/nginx/sbin/nginx -t -c /opt/nginx/conf/nginx.conf || (cat /opt/nginx/logs/error.log; false)

EXPOSE 80 443
CMD ["/opt/nginx/sbin/nginx","-g","daemon off;"]
