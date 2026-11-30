FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
COPY ops ./ops
RUN mkdir -p /app/data && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["node","server.js"]
