# 0 to Hero – Linux mit eigenem Sync-Server: Kurs bauen und zusammen mit PocketBase ausliefern.
# Bauen aus dem Hauptordner des Repos: docker build -f server/Dockerfile -t zerotohero-linux .

# --- Kurs ---------------------------------------------------------------------
# Der Kurs ist statisch und hängt nicht von der Architektur ab: immer auf der Plattform des Bauens erzeugen.
FROM --platform=$BUILDPLATFORM node:22-alpine AS kurs
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
# PUBLIC_SYNC=1 schaltet Anmeldung und Abgleich ein; der Kurs liegt im Container unter /
ARG SITE=http://localhost
ENV PUBLIC_SYNC=1 BASE_PATH=/ SITE=${SITE}
RUN npm run build

# --- Server -------------------------------------------------------------------
FROM alpine:3.21

# Gleiche PocketBase-Version wie zerotohero-health. Neue Versionen erst nach einem Test hochsetzen (server/README.md).
ARG PB_VERSION=0.40.6
ARG TARGETARCH=amd64

RUN apk add --no-cache ca-certificates tzdata unzip wget \
 && wget -q "https://github.com/pocketbase/pocketbase/releases/download/v${PB_VERSION}/pocketbase_${PB_VERSION}_linux_${TARGETARCH}.zip" -O /tmp/pb.zip \
 && unzip -q /tmp/pb.zip pocketbase -d /usr/local/bin \
 && rm /tmp/pb.zip \
 && apk del unzip \
 && adduser -D -H -u 10001 lth \
 && mkdir -p /pb/pb_data && chown lth /pb/pb_data

WORKDIR /pb
COPY server/pb_migrations ./pb_migrations
COPY --from=kurs /app/dist ./pb_public

USER lth
EXPOSE 8090
VOLUME /pb/pb_data

HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8090/api/health >/dev/null || exit 1

CMD ["pocketbase", "serve", "--automigrate=false", "--http=0.0.0.0:8090", "--dir=/pb/pb_data", "--migrationsDir=/pb/pb_migrations", "--publicDir=/pb/pb_public"]
