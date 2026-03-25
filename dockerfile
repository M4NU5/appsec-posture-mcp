FROM node:20-alpine AS builder
WORKDIR /build
# Install build tools required by better-sqlite3 native addon
RUN apk add --no-cache python3 make g++
COPY package*.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src/ ./src/
RUN npm run build && npm prune --production

FROM node:20-alpine AS runtime
WORKDIR /app

RUN addgroup -g 1001 -S appsec && \
    adduser -u 1001 -S appsec -G appsec

# Copy pre-built artefacts — avoids recompiling native addons in runtime image
COPY package.json ./
COPY --from=builder /build/node_modules ./node_modules
COPY --from=builder /build/dist ./dist

RUN mkdir -p /data && chown appsec:appsec /data

USER appsec

VOLUME ["/data"]
EXPOSE 3000

ENV NODE_ENV=production \
    SQLITE_PATH=/data/appsec.db \
    TRANSPORT=http \
    PORT=3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD wget -qO- http://localhost:3000/health || exit 1

CMD ["node", "dist/index.js"]
