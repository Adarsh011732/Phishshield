FROM node:22-alpine AS web-build
WORKDIR /app
COPY frontend/web/package*.json ./frontend/web/
RUN npm --prefix frontend/web ci --no-audit --no-fund
COPY frontend/web ./frontend/web
RUN npm --prefix frontend/web run build

FROM node:22-alpine
WORKDIR /app/server
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0 DISABLE_AUTO_ML=1
COPY server/package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY server/ ./
COPY --from=web-build /app/frontend/web/dist /app/frontend/web/dist
RUN chown -R node:node /app
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD node -e "fetch('http://127.0.0.1:3000/api/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "index.js"]
