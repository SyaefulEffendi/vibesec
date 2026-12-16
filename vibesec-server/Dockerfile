FROM node:22-alpine

# Prisma 6 pada Alpine membutuhkan OpenSSL & libc6-compat; wget untuk healthcheck
RUN apk add --no-cache openssl libc6-compat wget

WORKDIR /app

# Instal dependensi backend terlebih dahulu agar memanfaatkan cache layer Docker
COPY package.json ./
RUN npm install --no-audit --no-fund

# Salin schema Prisma & generate client
COPY prisma ./prisma
RUN npx prisma generate

# Salin source code backend & entrypoint
COPY src ./src
COPY docker-entrypoint.sh ./docker-entrypoint.sh

# Pastikan script entrypoint aman dari CRLF Windows dan dijalankan sebagai non-root
RUN sed -i 's/\r$//' /app/docker-entrypoint.sh \
  && chmod +x /app/docker-entrypoint.sh \
  && mkdir -p /app/logs \
  && chown -R node:node /app

USER node

EXPOSE 4000

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
  CMD wget -qO- http://127.0.0.1:4000/api/health || exit 1

ENTRYPOINT ["sh", "/app/docker-entrypoint.sh"]
