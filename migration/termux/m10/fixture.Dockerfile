FROM postgres:18.7-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 runit curl openssl util-linux age && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /data/data/com.termux/files/home /data/data/com.termux/files/usr/bin && \
    chown postgres:postgres /data/data/com.termux/files/home && chmod 700 /data/data/com.termux/files/home && \
    for tool in bash sh python3 openssl curl pg_dump pg_restore pg_ctl pg_isready initdb createdb psql runsv sv svlogd flock age; do \
      ln -s "$(command -v "$tool")" "/data/data/com.termux/files/usr/bin/$tool"; \
    done && printf '#!/bin/sh\nif [ "$1" = -m ]; then printf "aarch64\\n"; else exec /usr/bin/uname "$@"; fi\n' \
      >/data/data/com.termux/files/usr/bin/uname && chmod 755 /data/data/com.termux/files/usr/bin/uname
ENV HOME=/data/data/com.termux/files/home PYTHONDONTWRITEBYTECODE=1 M10_CONTAINER_FIXTURE=1
USER postgres
ENTRYPOINT ["python3", "/repo/migration/termux/m10/integration_fixture.py"]
