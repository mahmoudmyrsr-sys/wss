# WSS — سجل العاملين (Node بدون أي مكتبات خارجية)
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY . .
EXPOSE 10000
CMD ["node", "server.js"]
