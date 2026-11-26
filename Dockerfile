FROM node:22-slim
WORKDIR /app
COPY server.js package.json ./
COPY public ./public
ENV PORT=3000 DATA_DIR=/data COOKIE_SECURE=1 TRUST_PROXY=1
VOLUME /data
EXPOSE 3000
USER node
CMD ["node","server.js"]
