FROM node:22-bookworm-slim AS build
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10.17.1 --activate
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
COPY bench ./bench
COPY examples ./examples
RUN pnpm install --frozen-lockfile
RUN pnpm --filter @agentshield/dashboard build

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production PORT=3100
WORKDIR /app
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/apps/dashboard ./apps/dashboard
USER node
WORKDIR /app/apps/dashboard
EXPOSE 3100
CMD ["node", "/app/node_modules/next/dist/bin/next", "start", "-p", "3100"]
