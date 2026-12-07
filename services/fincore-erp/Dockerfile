FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --no-audit --no-fund

COPY tsconfig.server.json ./
COPY services ./services
COPY src ./src
RUN npm run build:fincore-erp

FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8080

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --omit=dev --no-audit --no-fund && \
    npm cache clean --force

COPY --from=builder --chown=node:node /app/dist-fincore-erp ./dist-fincore-erp

USER node
EXPOSE 8080

CMD ["node", "dist-fincore-erp/index.mjs"]
