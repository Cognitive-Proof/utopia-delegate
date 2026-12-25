# syntax=docker/dockerfile:1
# Utopia Delegation Service: Express, with the page built in.
#   docker build -t utopia-delegate .
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production PORT=8080
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json /app/tsconfig.json ./
COPY --from=build /app/src ./src
COPY --from=build /app/web ./web
USER node
EXPOSE 8080
CMD ["node_modules/.bin/tsx", "src/server.ts"]
