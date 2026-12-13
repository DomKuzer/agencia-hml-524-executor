FROM node:22-alpine
WORKDIR /app
COPY package.json alvos-16.json ./
COPY src ./src
COPY bin ./bin
RUN chmod +x bin/agencia-k-transition && ln -s /app/bin/agencia-k-transition /usr/local/bin/agencia-k-transition
USER node
ENTRYPOINT ["agencia-k-transition"]
CMD ["--help"]
