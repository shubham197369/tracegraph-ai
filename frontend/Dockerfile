FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .

ENV NEXT_TELEMETRY_DISABLED=1

EXPOSE 3000

ENTRYPOINT []
CMD ["npm", "run", "dev", "--", "-H", "0.0.0.0", "-p", "3000"]