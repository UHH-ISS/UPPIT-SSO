FROM node:18 as builder

WORKDIR /app

COPY user/package.json user/package-lock.json ./
RUN npm install

COPY user/ ./
RUN npm run build

COPY user/run-demo.sh /usr/local/bin/run-demo
CMD ["sh", "/usr/local/bin/run-demo"]
