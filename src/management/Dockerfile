FROM node:22-bookworm-slim AS build
WORKDIR /build/management
RUN corepack enable
COPY management/package.json management/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY management/tsconfig.json ./
COPY management/src ./src
COPY management/test ./test
COPY management/web ./web
RUN pnpm build:server && pnpm build:web && pnpm prune --prod

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /opt/personalsafer
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin personalsafer \
    && install -d -o personalsafer -g personalsafer -m 0700 /var/lib/personalsafer/releases
COPY --from=build --chown=personalsafer:personalsafer /build/management/dist ./dist
COPY --from=build --chown=personalsafer:personalsafer /build/management/node_modules ./node_modules
COPY --from=build --chown=personalsafer:personalsafer /build/management/package.json ./package.json
COPY --chown=personalsafer:personalsafer management/src/migrations ./migrations
COPY --chown=personalsafer:personalsafer electron/rules ./rules
USER personalsafer
VOLUME ["/var/lib/personalsafer/releases"]
EXPOSE 8443
CMD ["node", "dist/src/server.js"]
