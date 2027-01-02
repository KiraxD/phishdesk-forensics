# PhishDesk — small Node service, no build step.
FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

# Dependencies first so a source change does not reinstall them.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . .
RUN npm run build:web

# Reports live here. Mount a volume on this path to keep history across
# container restarts: -v phishdesk-data:/data
ENV DATA_DIR=/data
RUN mkdir -p /data
VOLUME ["/data"]

ENV PORT=3000
EXPOSE 3000
CMD ["node", "server.js"]
