FROM mcr.microsoft.com/playwright:v1.66.1-noble

WORKDIR /app
ENV NODE_ENV=production \
    PORT=8080 \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    HOME=/tmp

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY --chown=pwuser:pwuser src ./src
COPY --chown=pwuser:pwuser public ./public

USER pwuser
EXPOSE 8080
CMD ["node", "src/server.js"]
